"""Exercise a local macOS CLI without installing software or registering a job."""
import json
import os
import platform
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def fixtures(home):
    expected = set()
    for series in ('3.10', '3.11', '3.12', '3.14'):
        path = home / 'Library/Frameworks/Python.framework/Versions' / series
        (path / 'Headers').mkdir(parents=True)
        (path / 'Python').touch()
        (path / 'Headers/patchlevel.h').write_text(f'#define PY_VERSION "{series}.1"\n')
        expected.add(('python', series + '.1'))
    for version in ('8.0.100', '8.0.200', '11.0.100-preview.1'):
        path = home / '.dotnet/sdk' / version
        path.mkdir(parents=True)
        (path / 'dotnet.dll').touch()
        expected.add(('dotnet-sdk', version))
    for framework, family, marker in [
        ('Microsoft.NETCore.App', 'dotnet-runtime', 'System.Private.CoreLib.dll'),
        ('Microsoft.AspNetCore.App', 'aspnet-runtime', 'Microsoft.AspNetCore.dll'),
    ]:
        for version in ('8.0.1', '8.0.2'):
            path = home / '.dotnet/shared' / framework / version
            path.mkdir(parents=True)
            (path / marker).touch()
            (path / (framework + '.deps.json')).touch()
            expected.add((family, version))
    for version in ('17.0.11', '21.0.2'):
        path = home / 'Library/Java/JavaVirtualMachines' / version / 'Contents/Home'
        (path / 'bin').mkdir(parents=True)
        (path / 'bin/java').touch()
        (path / 'release').write_text(f'JAVA_VERSION="{version}"\nOS_ARCH="aarch64"\n')
        expected.add(('java', version))
    return expected


def check(cli):
    if sys.platform != 'darwin' or os.geteuid() == 0:
        raise SystemExit('Use a normal macOS account.')
    cli = cli.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='PatchHandler & QA ') as temp:
        home = Path(temp).resolve()
        expected = fixtures(home)
        apps = home / 'Applications'
        copies = [apps / 'Code QA.app', apps / 'Developer Tools/Editors/Code QA.app']
        helper = copies[0] / 'Contents/Helpers/Hidden QA.app'
        for path, version in [(copies[0], '1.0.1'), (copies[1], '1.0.2'), (helper, '9.9.9')]:
            contents = path / 'Contents'
            contents.mkdir(parents=True)
            (contents / 'Info.plist').write_bytes(plistlib.dumps(dict(
                CFBundleIdentifier='com.microsoft.VSCode', CFBundleName='Code QA',
                CFBundleShortVersionString=version)))
        (apps / 'linked-folder').symlink_to(apps, target_is_directory=True)
        env = dict(os.environ, HOME=str(home), RUSTUP_HOME=str(home / '.rustup'))
        env.pop('LOCALAPPDATA', None)

        def run(*args):
            result = subprocess.run([cli, *args], cwd=ROOT, env=env, capture_output=True,
                                    timeout=90, stdin=subprocess.DEVNULL)
            if result.returncode:
                raise RuntimeError(f'{args[0]} failed with exit {result.returncode}')
            return result

        def query(*args):
            return json.loads(run(*args, '--json').stdout)

        hints = query('cask-updates')
        if (set(hints) != {'items', 'skipped_items', 'checked', 'unreadable', 'ambiguous', 'unsupported', 'affected', 'security_unavailable', 'excluded', 'protected_branch', 'unconfirmed_receipts'}
                or not isinstance(hints['skipped_items'], dict)
                or len(hints['items']) > hints['checked']
                or any(set(row) != {'token', 'name', 'recorded', 'available', 'bundle_matched'} for row in hints['items'])):
            raise RuntimeError('Unexpected local Mac update review output')
        inventory = query('runtimes')
        actual = {(r['family'], r['version']) for r in inventory['instances']
                  if r['scope'] == 'user' and Path(r['location']).is_relative_to(home)}
        if not expected.issubset(actual):
            raise RuntimeError(f'Missing fixture versions {expected - actual}')
        setup = home / 'Python series.txt'
        query('export', setup, '--include-python', '--include-sdks')
        entries = setup.read_text(encoding='utf-8').splitlines()
        series = {v.rsplit('.', 1)[0] for family, v in expected if family == 'python'}
        if (not {'python.series.' + branch for branch in series}.issubset(entries)
                or any('/' in line or str(home) in line for line in entries)):
            raise RuntimeError('Portable Python export omitted a fixture or included a path')
        review = query('import', setup, 'windows', 'x64')
        if not {'8.0.1xx', '8.0.2xx'}.issubset(review['manual_sdk_bands']):
            raise RuntimeError('Portable list dropped a stable SDK feature band')
        if (not series.issubset(review['manual_python_series'])
                or any(row['id'].startswith('python.') for row in (review['plan'] or {}).get('items', []))):
            raise RuntimeError('Python reminders were dropped or entered an installation plan')
        inventory = query('scan')['inventory']
        actual = {(r['location'], r['version'], r['id']) for r in inventory['instances']
                  if r['scope'] == 'user' and r.get('location')
                  and Path(r['location']).is_relative_to(apps)}
        wanted = {(str(p), v, 'microsoft.visualstudiocode')
                  for p, v in zip(copies, ('1.0.1', '1.0.2'))}
        if actual != wanted:
            raise RuntimeError('Nested app copies, bundle boundaries or link exclusion failed')
        tags = query('cask-versions', 'firefox')
        major = platform.mac_ver()[0].split('.')[0]
        system = {'11':'big_sur', '12':'monterey', '13':'ventura', '14':'sonoma',
                  '15':'sequoia', '26':'tahoe', '27':'golden_gate'}[major]
        tag = {'arm64':'arm64_', 'x86_64':''}[platform.machine()] + system
        for token in ('firefox', 'visual-studio-code', 'godot@3'):
            versions = tags if token == 'firefox' else query('cask-versions', token)
            local = query('cask-local', token)
            if local != dict(token=token, platform_tag=tag, version=versions.get(tag),
                             listing_only=True, page='https://formulae.brew.sh/cask/' + token):
                raise RuntimeError('Unexpected local Mac directory selection')
        for arm in (True, False):
            if not any(v and k.startswith('arm64_') == arm for k, v in tags.items()):
                raise RuntimeError('Missing Firefox architecture coverage')
        preview = run('schedule', 'preview', '09:00', '24', '--refresh')
        description, marker, xml = preview.stderr.partition(b'<?xml')
        if not description.strip() or not marker:
            raise RuntimeError('Missing schedule description or LaunchAgent XML')
        job = plistlib.loads(marker + xml)
        # App bundles keep data in Contents/Resources; the LaunchAgent runs from there.
        data = cli.parent.parent / 'Resources' if cli.parent.name == 'MacOS' else cli.parent
        if (job.get('Label') != 'com.patchhandler.check'
                or job.get('ProgramArguments') != [str(cli), 'scheduled-check', '--refresh']
                or Path(job.get('WorkingDirectory', '')).resolve() != (
                    data if (data / 'catalog').exists() else ROOT).resolve()
                or job.get('StartCalendarInterval') != [{'Hour': 9, 'Minute': 0}]
                or job.get('RunAtLoad') is not False
                or (home / 'Library/LaunchAgents').exists()):
            raise RuntimeError('Unexpected daily schedule preview')
        cache = home / '.patchhandler/pilot-v1'
        history = cache / 'history.json'
        activation = cache / 'desktop-activation'
        cache.mkdir(parents=True, exist_ok=True)
        (cache / 'preferences.json').write_text(json.dumps({
            'schema': 1, 'workers': 2, 'rate_mib': 0, 'daily_more_apps': True,
        }), encoding='utf-8')
        suggestions = cache / 'daily-suggestions.json'
        saved = b'[100,{"mozilla.firefox":"162.0.1"}]'
        for resident in (False, True):
            if resident:
                activation.mkdir()
                suggestions.write_bytes(saved)
            previous = json.loads(history.read_text()) if history.exists() else []
            result = query('scheduled-check')
            events = json.loads(history.read_text())
            if (result['operation'] != 'scheduled-check' or result['unavailable'] != 0
                    or len(events) != len(previous) + 1
                    or events[:-1] != previous
                    or events[-1]['operation'] != 'scheduled-check'
                    or events[-1]['advisory_summary'] != result['advisory_summary']
                    or result['notification'] != 'disabled'
                    or events[-1]['notification'] != result['notification']):
                raise RuntimeError('Offline scheduled check did not preserve and append history')
            if (activation.exists() != resident
                    or (resident and any(activation.iterdir()))
                    or (home / 'Library/LaunchAgents').exists()
                    or (cache / 'last-alert.json').exists()):
                raise RuntimeError('Offline scheduled check left unexpected activation or automation state')
            if resident and suggestions.read_bytes() != saved:
                raise RuntimeError('Offline check changed existing daily suggestions')
            if not resident and suggestions.exists():
                raise RuntimeError('Offline check created daily suggestions')
        print('Passed nine runtime fixtures, nested app copies, bundle/link boundaries, Intel and Apple silicon listings, daily preview and offline scheduled checks')


if __name__ == '__main__':
    subprocess.run(['cargo', 'build', '--locked', '--bin', 'patchhandler'], cwd=ROOT,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(ROOT / 'target')), check=True)
    check(ROOT / 'target/debug/patchhandler')
