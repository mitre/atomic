# Caldera plugin: Atomic 

## Overview:

The Atomic plugin converts Red Canary’s Atomic Red Team tests from their open-source GitHub repository into Caldera abilities for granular ATT&CK simulation.

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

### Context:
Atomic-level detection validation

## Installation:

Atomic comes with Caldera and is enabled by default. To add it manually:

1. Clone this repository into Caldera's `plugins` folder: `cd <path to caldera>/plugins && git clone https://github.com/mitre/atomic.git`
2. Stop Caldera and add `- atomic` to the `plugins` list in `conf/local.yml` (`conf/default.yml` before the first start and with `--insecure`).
3. Start Caldera with `--build` to build the web UI with the page of the plugin.

The first start clones the Atomic Red Team repository into `plugins/atomic/data/atomic-red-team` and imports the tests as abilities. The web interface answers when the log says `All systems ready`.

## Dependencies/Requirements:

- The Python packages of the core framework
- `git`
- Access to github.com and 500 MB+ of free disk space, for the first start. After a failed download, Caldera starts without the abilities and tries again at the next start.

## Getting Started:

The page "atomic" under Plugins shows how many abilities the plugin has imported. Click "View Abilities" to see them on the abilities page. There you can filter them by tactic, technique and platform.

To change an ability, click it, edit it and click "Save". To return to the tests of the repository, see "Import the tests again" below.

## Known Limitations:

- ART tests only specify techniques they address. This plugin creates a mapping and import abilities under the corresponding tactic. Yet sometimes multiple tactics are a match, and we do not know which one the test addresses. This will be fixed in the future thanks to the ATT&CK sub-techniques. As of now, we use a new tactic category called "multiple".
- The lines of a command, a cleanup or a prerequisite are joined into one: with `&&` for cmd, with `;` for the other shells. Comment lines are left out. PowerShell texts in quotes keep their line breaks, written as `` `n ``. In sh a here-document (`<< EOF`) becomes one line too, and its command fails.
- The prerequisites of an ART test run on the agent, in front of the command of the ability: each check, and the installation if the check fails. This can download and install programs. A prerequisite whose installation only prints a text, or whose check has no `exit`, is left out.
- The files of the Atomic Red Team repository that a test names are payloads of the ability. A test that names a folder with more than 50 files is left out.
- The log names each test and file that is left out, and why. A test with `]}` behind a variable is one of them.
- Tests are imported with the tactic `redcanary-unknown` if the technique is missing from `enterprise-attack.json` of the repository.
- Caldera escapes spaces, quote marks and special signs such as `$`, `#`, `@`, `%` or `?` in a value for a variable. In a text in quotes, or in a prerequisite that runs in another shell, the escape signs can stay in the value: `lab pc` can arrive as `lab\ pc`. Check passwords with such signs. Letters, digits and the signs `. _ - / :` arrive as they are.

## Files on the target:

The plugin uses these folders in place of `PathToAtomicsFolder` and of the folder where Atomic Red Team installs itself:

| | Windows | Linux, MacOS |
|---|---|---|
| Files of the ability | `C:\caldera-<paw>\<start of the ability id>` | `/tmp/caldera-<paw>/<start of the ability id>` |
| `ExternalPayloads`: downloads of the prerequisites, for all abilities of the agent | `C:\caldera-<paw>\ExternalPayloads` | `/tmp/caldera-<paw>/ExternalPayloads` |

The user of the agent needs write access there. The cleanup of an ability removes its own folder; in cmd and PowerShell the folder stays if the cleanup of the test itself ends early with `exit`. `ExternalPayloads` stays: delete it when you are done.

## Values that you have to give:

Some tests come with an example value, such as `/path/to/script`, `target.example.com` or `DOMAIN\user`, or with an empty one. Such a value is a variable of the ability, for example `#{atomic.T1105.remote_host}`. The description of the ability lists its variables under "Needs a value for", with the example of the test.

Before you start the operation, add a fact with the same name (`atomic.T1105.remote_host`) and your value to its fact source. The ability runs once all its variables have a value. The steps of the operation (`/api/v2/operations/<id>/steps`) name a missing fact.

Tests of one technique share a variable if they have the same input with the same example; for a password, the account and the computer of the test are the same too. Other variables of that name end with a number. The numbers follow the order of the tests in the repository: after a new import, compare the descriptions with your facts before you use them again.

## Import the tests again:

The tests are imported once, and the abilities stay after an update of the plugin. A new import first brings `plugins/atomic/data/atomic-red-team` to the latest commit on GitHub, which replaces your own changes in that folder. To import your own version of the tests, keep a copy of it and delete the `.git` folder in `plugins/atomic/data/atomic-red-team`: the plugin then imports the folder as it is.

To import the tests again:

1. Stop Caldera as usual, so that it saves its state.
2. If you changed abilities of this plugin, keep a copy of `plugins/atomic/data/abilities`: your changes are in there.
3. Delete the folder `plugins/atomic/data/abilities`. To repair an incomplete download, also delete `plugins/atomic/data/atomic-red-team`.
4. Take the line `- atomic` out of the `plugins` list in your settings file (`conf/local.yml`, or `conf/default.yml` with `--insecure`).
5. Start Caldera, wait until it is ready, and stop it again. This removes the old abilities from the saved state.
6. Put the line `- atomic` back and start Caldera.
7. Make your own changes again in the new abilities. Use your copy to read them: a file from it brings the old command back.

Use the version of Caldera that comes with this version of the plugin. An ability keeps its id if its test is unchanged. An ability with a changed test has a new id: add it to your adversary profiles again.

[Read the full docs](https://caldera.readthedocs.io/en/latest/Plugin-library.html#atomic)
