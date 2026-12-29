"""Do not leave unattended service or installer processes waiting on GUI errors."""
import multiprocessing
import sys
import traceback
from desktop.launch import main

if __name__ == '__main__':
    multiprocessing.freeze_support()
    try:
        sys.exit(main())
    except Exception as exc:
        if sys.argv[1:2] not in (['--service'], ['--daemon'], ['--install'], ['--smoke'], ['--service-smoke']):
            raise
        # Keep diagnostics independent of subscription URLs and local user paths.
        frames = traceback.extract_tb(exc.__traceback__)
        line = next((frame.lineno for frame in reversed(frames) if 'desktop' in frame.filename), 0)
        sys.exit(1000 + line)
