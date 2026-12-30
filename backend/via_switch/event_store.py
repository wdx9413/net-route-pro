"""SQLite persistence for console events and sampled connection lifetimes."""
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from . import compiler, portable

EVENT_BATCH_SIZE = 50
EVENT_FLUSH_INTERVAL = 0.5
EVENT_LIMIT = 2000
FALLBACK_LIMIT = 2000


class EventStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._pending = []
        self.retention = -1
        self._last_flush = time.monotonic()
        with closing(self._connect(create=True)):
            pass

    def _connect(self, create=False, *, reading=False):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute('PRAGMA synchronous=NORMAL')
        if create:
            os.chmod(self.path, 0o600)
            portable.owned(self.path)
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, time REAL, kind TEXT, message TEXT, host TEXT
                );
                CREATE TABLE IF NOT EXISTS fallback_domains (
                    host TEXT PRIMARY KEY, last_seen REAL NOT NULL, chains TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS fallback_recent ON fallback_domains(last_seen DESC,host);
                CREATE TABLE IF NOT EXISTS connections (
                    record_id TEXT PRIMARY KEY, runtime_id TEXT NOT NULL, core_id TEXT NOT NULL,
                    started_at REAL NOT NULL, last_seen REAL NOT NULL, host TEXT NOT NULL,
                    destination TEXT NOT NULL, protocol TEXT NOT NULL, rule TEXT NOT NULL,
                    rule_payload TEXT NOT NULL, chains TEXT NOT NULL, upload INTEGER NOT NULL,
                    download INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
                    duration_estimated INTEGER NOT NULL, status TEXT NOT NULL, samples INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS connections_started ON connections(started_at DESC);
                CREATE INDEX IF NOT EXISTS connections_status ON connections(status);
            ''')
            db.execute('BEGIN IMMEDIATE')
            columns = {row[1] for row in db.execute('PRAGMA table_info(connections)')}
            if 'port' not in columns:
                db.execute("ALTER TABLE connections ADD COLUMN port TEXT DEFAULT ''")
            if 'process' not in columns:
                db.execute("ALTER TABLE connections ADD COLUMN process TEXT DEFAULT ''")
            if 'last_activity' not in columns:
                db.execute('ALTER TABLE connections ADD COLUMN last_activity REAL')
            self._backfill_fallbacks(db)
            db.execute("UPDATE connections SET status='interrupted', duration_estimated=1 WHERE status='active'")
            db.commit()
        if reading and self.retention > 0:
            self._expire(db)
            db.commit()
        return db

    def history(self, days):
        with self._lock:
            self.retention = days
            if not days:
                self._pending.clear()
            with closing(self._connect()) as db:
                self._expire(db)
                db.commit()

    def _expire(self, db):
        if self.retention == 0:
            db.execute("DELETE FROM events")
            db.execute("DELETE FROM connections")
            db.execute("DELETE FROM fallback_domains")
        elif self.retention > 0:
            cutoff = time.time() - self.retention * 86400
            db.execute("DELETE FROM events WHERE time < ?", (cutoff,))
            db.execute("DELETE FROM connections WHERE last_seen < ?", (cutoff,))
            db.execute("DELETE FROM fallback_domains WHERE last_seen < ?", (cutoff,))

    def _insert_events(self, db, rows):
        db.executemany('INSERT INTO events(time,kind,message,host) VALUES(?,?,?,?)', rows)
        self._expire(db)
        db.execute('DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM events)', (EVENT_LIMIT,))

    def _flush_locked(self):
        if not self._pending:
            return
        with closing(self._connect()) as db:
            self._insert_events(db, self._pending)
            db.commit()
        self._pending.clear()
        self._last_flush = time.monotonic()

    def flush(self):
        with self._lock:
            self._flush_locked()

    def append_event(self, kind, message, host='', at=None, buffered=False):
        with self._lock:
            if not self.retention:
                return
            self._pending.append((at, kind, message, host))
            del self._pending[:-EVENT_LIMIT]
            if (not buffered or len(self._pending) >= EVENT_BATCH_SIZE
                    or time.monotonic() - self._last_flush >= EVENT_FLUSH_INTERVAL):
                self._flush_locked()

    def events(self, query='', page=1, *, blocked=False):
        self.flush()
        if not self.path.exists():
            return {'items': [], 'total': 0, 'page': 1}
        with closing(self._connect(reading=True)) as db:
            db.row_factory = sqlite3.Row
            clause = '%' + query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            where = "(message LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\')"
            if blocked:
                where += " AND (message LIKE '% using REJECT' OR message LIKE '% using REJECT-DROP')"
            total = db.execute("SELECT count(*) FROM events WHERE " + where, (clause, clause)).fetchone()[0]
            page = max(1, min(page, (total + 49) // 50))
            rows = db.execute("SELECT * FROM events WHERE " + where + " ORDER BY id DESC LIMIT 50 OFFSET ?",
                              (clause, clause, (page - 1) * 50)).fetchall()
        return {'items': [dict(row) for row in rows], 'total': total, 'page': page}

    def sample(self, runtime_id, rows, sampled_at):
        observed = set()
        fallbacks = []
        with self._lock, closing(self._connect()) as db:
            if not self.retention:
                return
            if self._pending:
                self._insert_events(db, self._pending)
            for row in rows:
                core_id = str(row['id'])
                record_id = runtime_id + ':' + core_id
                observed.add(core_id)
                start = float(row['start_at'])
                metadata = row['metadata']
                host = str(metadata.get('host') or metadata.get('destinationIP') or '')
                destination_ip = str(metadata.get('destinationIP') or '')
                destination_port = str(metadata.get('destinationPort') or '')
                destination = str(metadata.get('remoteAddress') or metadata.get('destination') or
                                  (destination_ip + (':' + destination_port if destination_port else '') if destination_ip else ''))
                chains = json.dumps(row['chains'], ensure_ascii=False)
                if str(row.get('rule')).casefold() == 'match':
                    fallbacks.append((host, sampled_at, chains))
                upload = int(row.get('upload') or 0)
                download = int(row.get('download') or 0)
                duration = max(0, int((sampled_at - start) * 1000))
                db.execute('''INSERT INTO connections(
                    record_id,runtime_id,core_id,started_at,last_seen,host,destination,protocol,
                    rule,rule_payload,chains,upload,download,duration_ms,duration_estimated,status,samples,last_activity,process,port
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?) ON CONFLICT(record_id) DO UPDATE SET
                    last_seen=excluded.last_seen,process=excluded.process,port=excluded.port,host=excluded.host,destination=excluded.destination,
                    protocol=excluded.protocol,rule=excluded.rule,rule_payload=excluded.rule_payload,
                    chains=excluded.chains,upload=excluded.upload,download=excluded.download,
                    duration_ms=excluded.duration_ms,duration_estimated=1,status='active',samples=connections.samples+1,
                    last_activity=CASE WHEN excluded.upload>connections.upload OR excluded.download>connections.download
                        THEN excluded.last_seen ELSE connections.last_activity END''',
                           (record_id, runtime_id, core_id, start, sampled_at, host, destination,
                            str(metadata.get('network') or metadata.get('type') or ''), str(row.get('rule') or ''),
                            str(row.get('rulePayload') or ''), chains, upload, download, duration, 1, 'active',
                            sampled_at if upload or download else None, str(metadata.get('process') or ''), destination_port))
            active = db.execute("SELECT record_id,started_at,last_seen FROM connections WHERE runtime_id=? AND status='active'",
                                (runtime_id,)).fetchall()
            for record_id, start, last_seen in active:
                core_id = record_id.split(':', 1)[1]
                if core_id in observed:
                    continue
                duration = max(0, int((last_seen - start) * 1000))
                db.execute("UPDATE connections SET status='closed',duration_ms=?,duration_estimated=1 WHERE record_id=?",
                           (duration, record_id))
            self._remember_fallbacks(db, fallbacks)
            self._prune(db)
            db.commit()
            if self._pending:
                self._pending.clear()
                self._last_flush = time.monotonic()

    def interrupt(self, runtime_id):
        with closing(self._connect()) as db:
            db.execute('''UPDATE connections SET status='interrupted',duration_estimated=1,
                duration_ms=MAX(0, CAST((last_seen-started_at)*1000 AS INTEGER))
                WHERE runtime_id=? AND status='active' ''', (runtime_id,))
            db.commit()

    def recent_apps(self):
        with closing(self._connect(reading=True)) as db:
            return [row[0] for row in db.execute(
                "SELECT process FROM connections WHERE process != '' GROUP BY process ORDER BY max(last_seen) DESC LIMIT 50")]

    def latest(self, host, port, process):
        with closing(self._connect(reading=True)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("""SELECT last_seen,started_at,rule,rule_payload,chains,process FROM connections
                WHERE host = ? COLLATE NOCASE AND port = ? AND (? = '' OR process = ?)
                ORDER BY last_seen DESC LIMIT 1""", (host, str(port), process, process)).fetchone()
        if row:
            return dict(row, chains=json.loads(row['chains']))

    @staticmethod
    def _remember_fallbacks(db, observations):
        # Keep only the most recent chain per canonical host. A long-lived connection
        # is sampled repeatedly, so sample counts would not be request counts.
        domains = {}
        for host, seen, chains in observations:
            try:
                name = compiler.domain(host)
            except ValueError:
                continue
            if name.replace('.', '').isdigit():
                continue
            if name not in domains or seen > domains[name][0]:
                domains[name] = (seen, chains)
        if not domains:
            return
        db.executemany('''INSERT INTO fallback_domains(host,last_seen,chains) VALUES(?,?,?)
            ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen,chains=excluded.chains
            WHERE excluded.last_seen > fallback_domains.last_seen''',
                       ((host, *value) for host, value in domains.items()))
        db.execute('''DELETE FROM fallback_domains WHERE host IN
            (SELECT host FROM fallback_domains ORDER BY last_seen DESC,host LIMIT -1 OFFSET ?)''',
                   (FALLBACK_LIMIT,))

    def _backfill_fallbacks(self, db):
        # Also pick up retained samples from an already running older collector.
        self._remember_fallbacks(db, db.execute(
            "SELECT host,last_seen,chains FROM connections WHERE rule='MATCH' COLLATE NOCASE"))

    def fallbacks(self, query, page, assigned, include_assigned):
        if not self.retention:
            return {'items': [], 'total': 0, 'page': 1}
        with self._lock, closing(self._connect(reading=True)) as db:
            self._backfill_fallbacks(db)
            db.commit()
            rows = db.execute('SELECT host,last_seen,chains FROM fallback_domains ORDER BY last_seen DESC,host')
            search = query.casefold()
            matches = []
            for host, seen, chains in rows:
                target, rule_name = assigned(host)
                if not include_assigned and target:
                    continue
                if search and search not in host and search not in chains.casefold():
                    try:
                        if search not in host.encode('ascii').decode('idna').casefold():
                            continue
                    except UnicodeError:
                        continue
                matches.append((host, seen, chains, target, rule_name))
        page = max(1, min(page, (len(matches) + 49) // 50))
        items = [{'host': host, 'last_seen': seen, 'chains': json.loads(chains), 'assigned': target,
                  'assigned_rule': rule_name}
                 for host, seen, chains, target, rule_name in matches[(page - 1) * 50:page * 50]]
        return {'items': items, 'total': len(matches), 'page': page}

    def connections(self, query='', page=1, order='recent'):
        if not self.path.exists():
            return {'items': [], 'total': 0, 'page': 1}
        clause = '%' + query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        ordering = 'duration_ms DESC, started_at DESC' if order == 'duration' else 'started_at DESC'
        with closing(self._connect(reading=True)) as db:
            db.row_factory = sqlite3.Row
            where = "(host LIKE ? ESCAPE '\\' OR process LIKE ? ESCAPE '\\' OR destination LIKE ? ESCAPE '\\' OR rule LIKE ? ESCAPE '\\' OR rule_payload LIKE ? ESCAPE '\\' OR chains LIKE ? ESCAPE '\\')"
            params = (clause,) * 6
            total = db.execute('SELECT count(*) FROM connections WHERE ' + where, params).fetchone()[0]
            page = max(1, min(page, (total + 49) // 50))
            rows = db.execute('SELECT * FROM connections WHERE ' + where + ' ORDER BY ' + ordering + ' LIMIT 50 OFFSET ?',
                               params + ((page - 1) * 50,)).fetchall()
            stats = {}
            for label, key in [('应用', 'process'), ('目标', 'host'), ('出口链', 'chains'), ('规则', 'rule_payload')]:
                top = db.execute(f'SELECT {key}, count(*), sum(upload+download) FROM connections '
                                 f"WHERE {key} != '' GROUP BY {key} ORDER BY 3 DESC LIMIT 5")
                stats[label] = [(' → '.join(json.loads(name)) if key == 'chains' else name, count, size)
                                for name, count, size in top]
        items = []
        for row in rows:
            item = dict(row)
            item['chains'] = json.loads(item['chains'])
            item['duration_estimated'] = bool(item['duration_estimated'])
            items.append(item)
        return {'items': items, 'total': total, 'page': page, 'stats': stats}

    def _prune(self, db):
        self._expire(db)
        db.execute('''DELETE FROM connections WHERE status != 'active' AND record_id NOT IN (
            SELECT record_id FROM connections WHERE status != 'active'
            ORDER BY started_at DESC LIMIT 2000
        )''')
