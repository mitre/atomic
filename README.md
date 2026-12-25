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
- A test that cannot be read is left out, and the log has a warning with its name. The log also has a warning if a test names a file of the repository in a way that the plugin does not understand. The file is then not a payload.
- A value for a variable is escaped by Caldera for the shell of the ability. In a text in quotes, or in a prerequisite that runs in another shell, a value with spaces or quotes can arrive changed.

## Files on the target:

`PathToAtomicsFolder` is a folder that no target has, and so is the folder where Atomic Red Team installs itself (`C:\AtomicRedTeam`, `~/AtomicRedTeam` or `/tmp/AtomicRedTeam`). The plugin writes a real one instead:

| | Windows | Linux, macOS |
|---|---|---|
| Files of the ability, in the order of the repository | `C:\caldera-<paw>\<start of the ability id>` | `/tmp/caldera-<paw>/<start of the ability id>` |
| `ExternalPayloads`: what prerequisites download, for all abilities of the agent | `C:\caldera-<paw>\ExternalPayloads` | `/tmp/caldera-<paw>/ExternalPayloads` |

The ability copies its payloads there before anything else, and its cleanup removes its own folder. In cmd and PowerShell the folder stays if the cleanup of the test itself ends early with `exit`. `ExternalPayloads` stays, so that nothing is downloaded twice; delete it when you are done. The user of the agent needs the right to write there.

## Values that you have to give:

Some tests come with a value that is only an example, such as `/path/to/script`, `target.example.com` or `DOMAIN\user`, or with none. Such a value is a variable of the ability, for example `#{atomic.T1105.remote_host}`. The description of the ability lists its variables under "Needs a value for", with the example of the test. Add a fact with the same name (`atomic.T1105.remote_host`) and your value to the fact source of the operation. Without a value the ability does not run. Give the value before the operation starts: once the planner has no more steps, a new value does not start the ability any more. A default that works as it is, such as a file in `/tmp`, stays filled in.

Tests of one technique share a variable if they have the same input with the same example. For a password, the account and the computer of the test must also be the same. Otherwise the name ends with a number.

The numbers follow the order of the tests in the repository. After an import of a newer version, a number can belong to another test: compare the descriptions with your facts before you use them again.

## Import the tests again:

The tests are imported only once. A server that has them already keeps the old abilities after an update of this plugin. To import them again:

1. Stop Caldera.
2. If you changed abilities of this plugin, keep a copy of `plugins/atomic/data/abilities`: your changes are in there.
3. Delete the folder `plugins/atomic/data/abilities`.
4. Start Caldera. The import takes a while.

An ability keeps its id if its test did not change, so adversary profiles find it again.
