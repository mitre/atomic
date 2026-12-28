"""Makes a variable of Caldera out of each value of an Atomic test that is only an example."""
import re

RE_VARIABLE = re.compile('(#{(.*?)})', re.DOTALL)
# Caldera takes a variable and a later ]} on its line for a limit such as #{x[filters(max=3)]}. If it is none, the planning of the whole operation fails.
# The rule of core is BasePlanningService.re_limited. The paw is left out here, because core fills it in before it looks for limits
RE_FALSE_LIMIT = re.compile(r'#{(?!paw}).*]}')
VARIABLE = 'atomic.%s.%s'  # technique and input. No variable of Caldera itself starts like this

# A value that nobody can use as it is
RE_EXAMPLE = re.compile('|'.join((
    r'(?i:(?:^|[/\\])(?:path[/\\]+to|your[/\\]+path)(?:[/\\]|$))', r'(?i:^[a-z]:\\path\\)',  # /path/to/file, C:\Path\file
    r'^\[[^][]+\]$', r'^<[^<>]+>$', r'[/\\@=]<[A-Za-z][\w -]*>(?:[/\\:.]|$)', r'(?i:^n/a$)',  # [User specified], http://<ip>/x
    r'(?i:(?:replace|change)[-_ ]?(?:me|with)|insert[-_ ]?\w+[-_ ]?here)',
    r'(?i:(?<![a-z])your[-_]?(?:own|domain|company|organi[sz]ation|tenant|host|server|user|account|password|key|token|id|ip|api|'
    r'bucket|email|name|project|secret|subscription)(?![a-z]))',
    r'^X{4,}$', r'^[A-Z]{2,}[0-9]*X{6,}$', r'^[a-z]+-(?:X{4,}|0?12345678[0-9a-f]*)$',  # the id of something in a cloud
    r'(?i:(?:^|_)example$|(?:user|password|email)_test$)', r'^my(?:[A-Z][a-z]+)+$',  # blob_example, myDiskName
    r'(?i:\b(?:contoso(?:cloud)?|fabrikam)\b)', r'(?i:^domain\\|@(?:my|your)?(?:domain|company|organi[sz]ation|tenant)\.\w+$)',  # DOMAIN\user, user@domain.com
    r'\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+\b',  # addresses that belong to nobody (RFC 5737)
    r'(?i:^(?:[a-z]+://)?(?:[\w.-]+@|(?<=/))[\w.-]+\.(?:example|test|invalid)(?:/|$))')))  # these three belong to nobody (RFC 2606)
RE_EXAMPLE_DOMAIN = re.compile(r'(?:^|[@/\\.])example\.(?:com|net|org|edu)(?![\w.-])', re.IGNORECASE)
# example.com answers a web request, so there it is a value that works
RE_WEB_ADDRESS = re.compile(r'(https?://)?(?:www\.)?example\.(?:com|net|org)(?:/\S*)?', re.IGNORECASE)
RE_WEB_REQUEST = re.compile(r'\b(?:curl|wget|iwr|Invoke-(?:WebRequest|RestMethod))\b|curl', re.IGNORECASE)
RE_ASKS_FOR_VALUE = re.compile(r'\byou(?: will)? need to set\b|\bvalid \w+ to authenticate\b', re.IGNORECASE)
RE_NOT_NEEDED = re.compile(r'optional|additional|allows defining|might be required', re.IGNORECASE)
RE_PRIVATE_ADDRESS = re.compile(r'(?:10\.\d+|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+')
RE_ABOUT_COMPUTER = re.compile(r'computer|host|machine|server|system|domain|address|\bip\b', re.IGNORECASE)
RE_COMPUTER = re.compile(r'(?!localhost(?::|$))[a-z][\w-]*(?:\.(?:local|lan|corp|internal))?(?::\d+)?', re.IGNORECASE)
RE_SHARE = re.compile(r'\\\\(?!localhost\\)[a-z][\w-]*\\', re.IGNORECASE)  # \\computer\share
RE_PERSON, RE_ABOUT_ACCOUNT = re.compile('[a-z]+[.][a-z]{5,}', re.IGNORECASE), re.compile(r'\b(?:user|account)\b', re.IGNORECASE)  # first.last; the ending of a file is shorter
RE_CLOUD_ID = re.compile(r'(?:project|account|tenant|subscription|client)[-_]id$', re.IGNORECASE)
RE_SCAN = re.compile('scan|sweep', re.IGNORECASE)
RE_NEW = re.compile('(?<![a-z])new(?![a-z])|creat|be reset to', re.IGNORECASE)  # the test itself makes it
RE_FILLED_BY_SHELL = re.compile(r'%\w+%|\$(?:env:|HOME|\()')
RE_NTLM = re.compile('[0-9a-f]{32}', re.IGNORECASE)
RE_EVERYWHERE = re.compile('root|administrator|admin|system|guest', re.IGNORECASE)  # accounts that need no example
# An example that stands in a command and not in an input. In quotes a name can have spaces.
RE_EXAMPLE_IN_COMMAND = re.compile(r'''(?i:(?<=["'])MADE_UP(?:[/\\][\w.*()-]+)*(?:[ ][\w.*()][\w.*()/\\-]*)+[.]\w+(?=["']) | (?<![\w}.:/\\])MADE_UP(?:[/\\][\w.*-]*)*)
                                       | \b[a-z]+-X{6,}\b'''.replace(
                                       'MADE_UP', r'(?:[a-z]:|~|\$\{?HOME\}?)?[/\\]{1,2}(?:path[/\\]{1,2}to|your[/\\]{1,2}path)(?![\w-])'), re.VERBOSE)
RE_DISTINCT = re.compile(r'(?=.*[\W\d_]).{6,}')  # an example that no other value holds by chance, as a plain word can be

# What an input is, told by the last word of its name
COMPUTER = {'host', 'hostname', 'computer', 'machine', 'server', 'dc', 'controller', 'ip', 'address', 'target', 'node'}
ACCOUNT = {'user', 'username', 'account', 'login', 'mailbox'}
SECRET = {'password', 'pass', 'passwd', 'pwd', 'hash', 'ntlm', 'secret', 'credential', 'credentials'}


def with_variables(entries: dict, test: dict) -> tuple[dict, dict[str, str]]:
    """
    Replace every value of a test that is only an example with a variable of Caldera.

    :param entries: Content of the file of the test: technique and all its tests
    :param test: The test, which is not changed
    :return: A copy of the test, and for each variable in it the text that explains it
    """
    tests = entries.get('atomic_tests') or []
    variables = _variables_of(entries['attack_technique'], tests if test in tests else [*tests, test])
    inputs, explained, examples = _inputs(test), {}, {}
    made_up = _made_up(test)
    for name in made_up:
        details, variable = inputs[name], variables[_plain(name), _meaning(test, name)]
        inputs[name] = dict(details, default='#{%s}' % variable)
        example = details.get('default')
        examples['' if example is None else str(example)] = inputs[name]['default']
        explained[variable] = ' '.join(str(details.get('description') or name).split()) + ('' if example is None else f' (example: {example})')
    for name in inputs.keys() - set(made_up):
        details = inputs[name]
        if details.get('default') is None:
            inputs[name] = dict(details, default='')  # one that is needed is made up
        elif isinstance(details['default'], str):
            inputs[name] = dict(details, default=_fill_in(details['default'], examples))

    def _in_commands(part, keys):
        """Put variables in the place of the examples that stand directly in the commands, and note in explained what each one replaces.

        :param part: executor or dependency of the test, which is not changed
        :param keys: names of the fields of part that hold a command
        :return: a copy of part with the changed commands
        """
        part = dict(part)
        for key in filter(part.get, keys):
            for match in reversed(_typed_in(part[key])):
                variable = variables[_plain_example(match[0]), match[0]]
                explained[variable] = f'instead of {match[0]}'
                part[key] = part[key][:match.start()] + '#{%s}' % variable + part[key][match.end():]
        return part

    changed = dict(test, input_arguments=inputs, executor=_in_commands(test['executor'], ('command', 'cleanup_command')))
    if test.get('dependencies'):
        changed['dependencies'] = [_in_commands(part, ('prereq_command', 'get_prereq_command')) for part in test['dependencies']]
    return changed, explained


def _variables_of(technique, tests):
    """
    Return the name of the variable for each example in the tests of a technique, given as its plain name and its meaning. Two examples
    never have one variable. A test that cannot be read is left out here, so that it does not cost the others.
    """
    inputs, typed_in = [], []
    for test in tests:
        try:
            inputs += [(_plain(name), _meaning(test, name)) for name in _made_up(test)]
            typed_in += [(_plain_example(match[0]), match[0]) for text in _texts(test) for match in _typed_in(text)]
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
    variables = {}
    for name, meaning in dict.fromkeys(inputs + typed_in):
        variable, number = VARIABLE % (technique, name), 1
        while variable in variables.values():
            number += 1
            variable = VARIABLE % (technique, f'{name}_{number}')
        variables[name, meaning] = variable
    return variables


def _plain(name):
    """Return the name of an input as a part of the name of a variable. Core reads what stands in [ ] as a limit."""
    return re.sub(r'[^\w-]', '_', name)


def _plain_example(text):
    """Return an example that stands in a command as a part of the name of a variable."""
    return re.sub(r'[^\w.-]+', '_', re.sub('X{6,}', '', text)).strip('_.-')


def _typed_in(text):
    """Return the matches of the examples that stand in a command and not in an input. For mktemp the X are no example."""
    return [match for match in RE_EXAMPLE_IN_COMMAND.finditer(text) if 'mktemp' not in text[text.rfind('\n', 0, match.start()) + 1:match.start()]]


def _inputs(test):
    """Return the inputs of a test. A name can be a number in the file, but in a command it is a text."""
    return {str(name): details or {} for name, details in (test.get('input_arguments') or {}).items()}


def _made_up(test):
    """Return the names of the inputs whose default is only an example, or that need a value and have none."""
    inputs = _inputs(test)
    lines = [line for text in _texts(test) for line in text.split('\n')]
    made_up = [name for name, details in inputs.items() if _is_example(test, name, details, lines)]
    somewhere_else = {name for name in made_up if _is_a(COMPUTER, name) or _is_a(ACCOUNT, name)}
    for name, details in inputs.items():
        value = str(details.get('default') or '')
        if name in made_up or not value or RE_FILLED_BY_SHELL.search(value):
            continue
        joined = {sign: {other for other in made_up if any(pair in line for line in lines for pair in pairs)}
                  for sign, pairs in (('@', [f'#{{{name}}}@#{{{other}}}' for other in made_up]), ('.', [f'#{{{other}}}.#{{{name}}}' for other in made_up]))}
        if (somewhere_else and set(_words(name)) & SECRET and not RE_NEW.search(f'{name} {details.get("description")}')
                or joined['@'] and _is_a(ACCOUNT, name) and not RE_EVERYWHERE.fullmatch(value) or joined['.']):
            made_up.append(name)
    return made_up


def _is_example(test, name, details, lines):
    """Tell if the default of an input is only an example, so that a user has to give a value. Without a default: if the input is needed.

    :param test: the test, for its name
    :param name: name of the input
    :param details: what the file says about the input: default, description
    :param lines: lines of all commands of the test
    :return: True or False
    """
    if details.get('default') is None:
        return not RE_NOT_NEEDED.search(f'{name} {details.get("description")}')
    value = str(details['default']).strip()
    if RE_EXAMPLE.search(value) or RE_SHARE.match(value) or RE_CLOUD_ID.search(name) or RE_ASKS_FOR_VALUE.search(str(details.get('description'))):
        return True
    if 'ntlm' in _words(name) and not RE_NTLM.fullmatch(value) and not RE_FILLED_BY_SHELL.search(value):
        return True
    if RE_EXAMPLE_DOMAIN.search(value):
        web = RE_WEB_ADDRESS.fullmatch(value)
        return not (web and (web[1] or any(RE_WEB_REQUEST.search(line) for line in lines if '#{%s}' % name in line)))
    if RE_PERSON.fullmatch(value) and RE_ABOUT_ACCOUNT.search(str(details.get('description'))) and not RE_NEW.search(f'{name} {details.get("description")}'):
        return True
    if _is_a(COMPUTER, name):
        scans = RE_SCAN.search(f'{test.get("name")} {details.get("description")}')
        if _words(name)[-1] == 'target' and not RE_ABOUT_COMPUTER.search(str(details.get('description'))):
            return False  # it can also be a process or a file
        return bool(RE_COMPUTER.fullmatch(value) or RE_PRIVATE_ADDRESS.fullmatch(value) and not scans)
    return False


def _meaning(test, name):
    """Return what a value for an input depends on: tests with the same meaning can share one value. A password also needs its account."""
    defaults = {other: str(details.get('default')) for other, details in _inputs(test).items()}
    belongs_to = [value for other, value in defaults.items() if _is_a(COMPUTER, other) or _is_a(ACCOUNT, other)] if set(_words(name)) & SECRET else []
    return (defaults[name], *belongs_to)


def _fill_in(value, examples):
    """Return a value with the variable for each example that stands in it as a whole word, not as a folder: name@made-up-project keeps the name."""
    for example, variable in examples.items():
        if RE_DISTINCT.fullmatch(example):
            value = variable.join(re.split(r'(?:(?<![\w/\\-])|(?<=://))%s(?![\w-])' % re.escape(example), value))
    return value


def _words(name):
    """Return the words of a name in small letters. They are told apart by capitals, digits and other signs: userName1 gives user, name, 1."""
    return [word.lower() for word in re.findall(r'[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+', name)]


def _is_a(kind, name):
    """Tell what an input is by the last word of its name, a word "name" not counted.

    :param kind: set of words, such as COMPUTER or ACCOUNT
    :param name: name of the input
    :return: True if the last word is in kind
    """
    words = [word for word in _words(name) if word != 'name']
    return bool(words) and (words[-1] in kind)


def _texts(test):
    """Return all commands of the given test in one list: command, cleanup, and those of its dependencies. Empty ones are left out."""
    parts = [test['executor'].get('command'), test['executor'].get('cleanup_command')]
    parts += [part.get(key) for part in test.get('dependencies') or [] for key in ('prereq_command', 'get_prereq_command')]
    return [part for part in parts if part]
