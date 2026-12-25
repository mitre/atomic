# Caldera plugin: Atomic 

## Overview:

The Atomic plugin converts Red Canary’s Atomic Red Team tests from their open-source GitHub repository into CALDERA abilities for granular ATT&CK simulation.

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

### Context:
Atomic-level detection validation

## Installation:

The Atomic plugin ships with CALDERA as a default plugin (a git submodule under
`plugins/atomic`). To add it manually:

1. Clone this repository into CALDERA's `plugins` folder:
`cd <path to caldera>/plugins`
`git clone https://github.com/mitre/atomic.git`
2. Enable the plugin by adding `- atomic` to the `plugins:` list in CALDERA's
`conf/local.yml` (or `conf/default.yml`).
3. Restart CALDERA.

On first load the plugin automatically clones Red Canary's Atomic Red Team
repository into `plugins/atomic/data/atomic-red-team` and imports the tests as
abilities — no manual cloning, requirements file, or path configuration is
required. The ATT&CK technique-to-tactic mapping is read from the
`enterprise-attack.json` file bundled inside that same repository, so no separate
CTI repository is needed. (This first import takes a while; see "Getting Started"
below.)

## Dependencies/Requirements:

- `git` available on the PATH (used to clone the Atomic Red Team repository).
- Python dependencies are provided by CALDERA core (e.g. PyYAML); the plugin has
no separate requirements file or install step.

## Getting Started:

The first time you access the Atomic plugin you will need to import the Atomic Red Team YAML files to populate Atomic Caldera's database. To do this click the "Add Abilities" button. Adding the abilities for the first time will take some time to complete, please be patient, the status will update when the import is completed.
 
### Selecting an Ability
To select an ability:
1. First select a tactic "Select ATT&CK tactic" drop down.
2. Next select the ability from the "Select ability" drop down.
 
After you have selected an ability you can use the left and right arrows to quickly move through the list of available abilities related to the selected tactic.
### Saving an Ability
If you have made changes to an ability and wish to save them:
1. Click the "Save Ability" button.
 
### Saving Variables
If you have made changes to variables and wish to save them:
1. Click the "Save Variables" button.
 
### Export a Single Ability
If you wish to export the selected ability only to Stockpile:
1. Click the Export Ability button.
  
### Export All Abilities
If you wish to export all of the abilities from Atomic Caldera to Stockpile:
1. Click the Export All Abilities button.
 
### Reloading Data (i.e. Start over)
If you wish to delete everything that has been imported and wish to start over, do so by:
1. Click the Reload Abilities button
2. Click the Yes button.
 
After clicking yes, it will then take some time for the abilities to complete reloading. NOTE: It is necessary to restart Caldera to view the new abilities. At the moment there is no way to force Chain to reload its database from the GUI.

## Known Limitations:

- ART tests only specify techniques they address. This plugin creates a mapping and import abilities under the corresponding tactic. Yet sometimes multiple tactics are a match, and we do not know which one the test addresses. This will be fixed in the future thanks to the ATT&CK sub-techniques. As of now, we use a new tactic category called "multiple".
- The lines of a command, a cleanup or a prerequisite are joined into one: with `&&` for cmd, with `;` for the other shells. Lines that are comments are left out. A text in quotes on several lines keeps its line breaks in PowerShell, where they are written as `` `n ``. In sh it does not, so a here-document (`<< EOF`) does not work. If it is not clear where a PowerShell statement ends, each line gets a `;` and the log has a warning with the name of the test.
- The prerequisites of an ART test run on the agent, in front of the command of the ability: each check, and the installation if the check fails. This can download and install programs. A prerequisite is left out if its installation only prints a text, if its check has no `exit`, or if it cannot be started from the shell of the command (the log then has a warning).
- ART tests are not full adversary attack chains/ emulations.
- Some ART tests are incomplete.
- The files of the Atomic Red Team repository that a test names are payloads of the ability. A folder brings all its files, and a test that names a folder with more than 50 files is left out, with a warning in the log. A file that cannot be read, or a link that leads out of the repository, is not sent; the log has a warning.
- A test that cannot be read is left out, and the log has a warning with its name. A whole file is left out, with its name in the log, if it is no valid YAML or has no list of tests or no technique; all other files are imported. If `enterprise-attack.json` is missing or cannot be read, the tests are imported with the tactic `redcanary-unknown`; an entry of this file that cannot be read costs only its own technique the tactic. A test is also left out if its command or cleanup has the signs `]}` anywhere behind a variable, because Caldera reads that as a limit of the variable and could not plan the operation. The log also has a warning if a test names a file of the repository in a way that the plugin does not understand: with a path that it cannot follow, or with the technique (`T1234`) and the name of the file as two separate texts. The file is then not a payload. A file whose name the test puts together in another way gets no warning.
- Caldera escapes spaces, quote marks and special signs such as `$`, `#`, `@`, `%` or `?` in a value for a variable; which signs, depends on the shell. In a text in quotes, or in a prerequisite that runs in another shell, the escape signs can stay in the value: `lab pc` can arrive as `lab\ pc`. This matters for passwords. A quote mark can also end a prerequisite too early, and then the whole ability fails. Letters, digits and the signs `. _ - / :` always arrive as they are.

## Files on the target:

`PathToAtomicsFolder` is a folder that no target has, and so is the folder where Atomic Red Team installs itself (`C:\AtomicRedTeam`, `~/AtomicRedTeam` or `/tmp/AtomicRedTeam`). The plugin writes a real one instead:

| | Windows | Linux, macOS |
|---|---|---|
| Files of the ability, in the order of the repository | `C:\caldera-<paw>\<start of the ability id>` | `/tmp/caldera-<paw>/<start of the ability id>` |
| `ExternalPayloads`: what prerequisites download, for all abilities of the agent | `C:\caldera-<paw>\ExternalPayloads` | `/tmp/caldera-<paw>/ExternalPayloads` |

The ability copies its payloads there before anything else, and its cleanup removes its own folder. In cmd and PowerShell the folder stays if the cleanup of the test itself ends early with `exit`. `ExternalPayloads` stays, so that nothing is downloaded twice; delete it when you are done. The user of the agent needs the right to write there.

The description of an ability is the text of the test. Where it mentions `PathToAtomicsFolder`, it means the folder of the ability.

## Values that you have to give:

Some tests come with a value that is only an example, such as `/path/to/script`, `target.example.com` or `DOMAIN\user`, or with none. Such a value is a variable of the ability, for example `#{atomic.T1105.remote_host}`. The description of the ability lists its variables under "Needs a value for", with the example of the test. Add a fact with the same name (`atomic.T1105.remote_host`) and your value to the fact source of the operation. Without a value the ability does not run. The report of the operation then only says that a fact is missing; the steps of the operation (`/api/v2/operations/<id>/steps`) name it. Give the value before the operation starts: once the planner has no more steps, a new value does not start the ability any more. A default that works as it is, such as a file in `/tmp`, stays filled in.

Tests of one technique share a variable if they have the same input with the same example. For a password, the account and the computer of the test must also be the same. Otherwise the name ends with a number.

The numbers follow the order of the tests in the repository. After an import of a newer version, a number can belong to another test: compare the descriptions with your facts before you use them again.

## Import the tests again:

The tests are imported only once. An import that did not get to its end, because Caldera was stopped or the disk was full, starts from the beginning at the next start. A server that already has the abilities of an import keeps them after an update of this plugin. They are in two places: in the folder `plugins/atomic/data/abilities` and in the saved state of Caldera. If you only delete the folder, every old ability whose test has changed since then comes back beside the new one. So Caldera has to start once without the plugin:

1. Stop Caldera as usual, so that it saves its state.
2. If you changed abilities of this plugin, keep a copy of `plugins/atomic/data/abilities`: your changes are in there.
3. Delete the folder `plugins/atomic/data/abilities`.
4. Take the line `- atomic` out of the `plugins:` list in your settings file (`conf/local.yml`, or `conf/default.yml` if you start Caldera with `--insecure`).
5. Start Caldera, wait until it is ready, and stop it again. This removes the old abilities from the saved state.
6. Put the line `- atomic` back and start Caldera. The import takes a while.
7. Make your own changes again in the new abilities. A file from your copy would bring the old command back.

If the first download was cut off with an older version of this plugin, `plugins/atomic/data/atomic-red-team` can stay incomplete, and then some or all abilities are missing. This version does not repair such a folder: in step 3 delete both `plugins/atomic/data/atomic-red-team` and `plugins/atomic/data/abilities`, and the plugin downloads and imports everything again.

This needs the version of Caldera that comes with this version of the plugin; an older one keeps the abilities of a plugin that is not in the list.

An ability keeps its id if its test did not change, so adversary profiles find it again. If the test did change, the ability has a new id: add it to your profiles again.
