"""Validate the GitHub Actions release ref before building. No local packaging or upload."""
import os
import re
import subprocess
import xml.etree.ElementTree as ET

REPO = 'wdx9413/via-switch-pro'
APK = 'ViaSwitchPro-arm64.apk'
DESKTOP = {'macOS': 'ViaSwitchPro-darwin-arm64.dmg', 'Windows': 'ViaSwitchPro-Setup.exe'}


def validate(tag, commit, main, version):
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', tag):
        raise ValueError('需要正式版本标签')
    if not commit or commit != main:
        raise ValueError('标签必须指向公开 main 当前提交')
    if version != tag[1:]:
        raise ValueError('Android 版本与标签不符')


if __name__ == '__main__':
    if os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('GITHUB_REPOSITORY') != REPO:
        raise SystemExit('请通过公开仓库的正式标签触发远端构建')
    main = subprocess.check_output(['gh', 'api', f'repos/{REPO}/branches/main', '--jq',
                                    '.commit.sha'], text=True).strip()
    manifest = ET.parse('mobile/android/AndroidManifest.xml').getroot()
    validate(os.environ['GITHUB_REF_NAME'], os.environ['GITHUB_SHA'], main,
             manifest.get('{http://schemas.android.com/apk/res/android}versionName'))
