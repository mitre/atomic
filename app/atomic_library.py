"""Gives the files and folders of the Atomic Red Team library a real place on the target."""
import os
import re
import shlex

# The folder of an agent on its target. No variable of a shell stands in it, because some texts in quotes would keep that as it is.
# Caldera fills in the paw, so that two agents on one computer do not touch the files of each other.
AGENT_FOLDER = {'windows': 'C:\\caldera-#{paw}', None: '/tmp/caldera-#{paw}'}  # nosec B108: it is not on this server. None stands for every other platform
EXTERNAL = 'ExternalPayloads'  # what prerequisites download is kept here, for all abilities of the agent
MAX_FILES = 50  # that a path can bring; in 2026 the biggest folder that a test names has 7
RE_LIBRARY = re.compile(r'''(?:\$\{(?:env:)?NAME\}|\$\(NAME\)|%NAME%|\$(?:env:)?NAME|NAME|(?P<installed>(?<=[a-z][:$])\\AtomicRedTeam\\atomics))
                            (?:[\\/]+\.\.[\\/]+(?:atomics|(?P<external>EXTERNAL))(?![\w.-]))?'''.replace('NAME', 'PathToAtomicsFolder').replace('EXTERNAL', EXTERNAL),
                        re.IGNORECASE | re.VERBOSE)
RE_PATH = re.compile(r'''((?:[\\/]+[^\\/\n"'`<>|;&*?]+)*)([\\/]*[^\\/\s"'`<>|;&]*[*?])?''')
RE_PATH_ENDS = re.compile(r'[\s,:(){}$%]+')  # signs that seldom stand in a name
RE_BESIDE = re.compile(r'(?<![\w\\/])(?:\.[\\/])?(?=T\d{4}(?:\.\d{3})?[\\/])')  # a path that starts in the folder of the library


class LibraryError(Exception):
    pass


class LibraryOnTarget:
    """The library as one ability finds it on its target: only with the files that the ability names."""

    def __init__(self, atomics_dir, platform, name):
        """
        :param atomics_dir: The atomics/ folder of the library on this server
        :param platform: Platform of the target
        :param name: Name of the folder of the ability on the target
        """
        self.atomics_dir = atomics_dir
        self.is_windows = platform == 'windows'
        self.sign = '\\' if self.is_windows else '/'
        agent_folder = AGENT_FOLDER.get(platform, AGENT_FOLDER[None])
        self.folder = f'{agent_folder}{self.sign}{name}'
        self.external = f'{agent_folder}{self.sign}{EXTERNAL}'

    def place_paths(self, text):
        """
        Replace the folder of the library in a text with the one on the target.

        :return: The text, and the paths of the library that it names, see _find()
        """
        paths = []

        def _place(match):
            if match['external']:
                paths.append((EXTERNAL, False))
                return self.external
            if match['installed'] and not self.is_windows:
                return match[0]
            if text[match.end():match.end() + 1] not in ('/', '\\'):
                paths.extend(self._find('/' + text[beside.end():]) for beside in RE_BESIDE.finditer(text))
            paths.append(self._find(text[match.end():]))
            return self.folder.partition(':')[2] if match['installed'] else self.folder

        return RE_LIBRARY.sub(_place, text), list(dict.fromkeys(paths))

    def files_of(self, paths):
        """
        Return the files that the target needs, as paths in the library.

        :raises LibraryError: If a folder has too many files to send them
        """
        files = []
        for path, _ in filter(all, paths):  # not the library as a whole, and nothing that is not in it
            here = os.path.join(self.atomics_dir, path)
            found = [here] if os.path.isfile(here) else [os.path.join(folder, name) for folder, _, names in os.walk(here) for name in sorted(names)]
            if len(found) > MAX_FILES:
                raise LibraryError(f'the folder {path} of the library has {len(found)} files, and at most {MAX_FILES} can be sent')
            files += [os.path.relpath(file, self.atomics_dir).replace(os.sep, '/') for file in found]
        return list(dict.fromkeys(files))

    def set_up(self, paths, payloads, executor):
        """
        Return the start of a command that puts each payload where the command looks for it. The agent has the payloads
        side by side in the folder where the command starts, and removes them behind it.

        :param paths: Paths of the library that the command, its prerequisites and its cleanup name
        :param payloads: Name of the payload for each file of files_of()
        :param executor: Which executor runs the command (cmd, psh, sh)
        """
        if not paths:
            return ''
        folders = {os.path.dirname(file) for file in payloads} | {path for path, _ in paths if path not in payloads}
        folders = {self.external if folder == EXTERNAL else self._on_target(folder) for folder in folders}
        folders = sorted(folder for folder in folders if not any(other.startswith(folder + self.sign) for other in folders))
        files = [(payload, self._on_target(file)) for file, payload in payloads.items()]
        if executor == 'cmd':
            return ' & '.join([f'(if not exist "{folder}" mkdir "{folder}")' for folder in folders]
                              + [f'copy /y "{payload}" "{file}" >nul' for payload, file in files] + [''])
        if executor == 'psh':
            return '; '.join([f'New-Item -ItemType Directory -Force {",".join(map(self._quoted_for_psh, folders))} | Out-Null']
                             + [f'Copy-Item -Force {self._quoted_for_psh(payload)} {self._quoted_for_psh(file)}' for payload, file in files] + [''])
        programs = [self._on_target(file) for file in payloads if os.access(os.path.join(self.atomics_dir, file), os.X_OK)]
        return '; '.join([f'mkdir -p {shlex.join(folders)}'] + [f'cp {shlex.join(pair)}' for pair in files]
                         + ([f'chmod +x {shlex.join(programs)}'] if programs else []) + [''])

    def take_away(self, paths, cleanup, executor):
        """Return the cleanup with a last step that removes the folder of the ability. The external payloads stay for the next ability."""
        if all(path == EXTERNAL for path, _ in paths):
            return cleanup
        # Windows does not remove the folder in which the shell is
        remove = dict(cmd=f'cd /d C:\\ & rmdir /s /q "{self.folder}"',
                      psh=f'Set-Location {"C:" if self.is_windows else ""}{self.sign}; Remove-Item -Recurse -Force {self._quoted_for_psh(self.folder)} -ErrorAction Ignore'
                      ).get(executor, f'rm -rf {shlex.quote(self.folder)}')
        if not cleanup.strip():
            return remove
        between = ' ' if cleanup.rstrip()[-1] in ';&' else ' & ' if executor == 'cmd' else '; '
        return f'{cleanup.rstrip()}{between}{remove}'

    def _on_target(self, path):
        return self.sign.join([self.folder, *filter(None, path.split('/'))])

    @staticmethod
    def _quoted_for_psh(text):
        return "'%s'" % text.replace("'", "''")

    def _find(self, text):
        """
        Find the path of the library with which a text starts.

        :return: The path, and True. If the library has no such path, because the test makes or downloads it: the folder in
            which it will be, and False
        """
        path, wildcard = RE_PATH.match(text).groups()
        parts = [part for part in re.split(r'[\\/]+', path) if part]
        found = ''
        for index, part in enumerate(parts):
            name, whole = self._name_in(found, part), part
            while not name and RE_PATH_ENDS.search(part):  # a name can have a space, but more often the path ends there
                part = part[:list(RE_PATH_ENDS.finditer(part))[-1].start()]
                name = self._name_in(found, part)
            if not name and wildcard and index == len(parts) - 1:
                return found, True
            if not name:
                return '/'.join(filter(None, [found, *self._made_later(parts[index:])[:-1]])), False
            found = f'{found}/{name}'.lstrip('/')
            if part != whole:
                break
        return found, True

    @staticmethod
    def _made_later(parts):
        """Return the names in the part of a path that is not in the library, up to one that is no plain name."""
        names = []
        for part in parts:
            name = RE_PATH_ENDS.split(part)[0]
            if not re.search(r'\w', name):
                break
            names.append(name)
            if name != part:
                break
        return names

    def _name_in(self, folder, name):
        """Return the name as the library writes it, or None. For Windows a name in other capitals is the same."""
        here = os.path.join(self.atomics_dir, folder)
        names = os.listdir(here) if os.path.isdir(here) else []
        if name in names:
            return name
        return next((other for other in sorted(names) if self.is_windows and other.lower() == name.lower()), None)
