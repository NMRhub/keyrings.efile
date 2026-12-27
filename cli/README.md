# keyrings.efile.cli

Command line tool to manage passwords stored by [keyrings.efile](https://github.com/NMRhub/keyrings.efile).

    pip install keyrings.efile.cli

or

    pip install keyrings.efile[cli]

## Usage

    keyrings-efile list                  # list stored services and users
    keyrings-efile show SERVICE USER     # display password
    keyrings-efile delete SERVICE USER   # delete entry
    keyrings-efile -l DEBUG list         # enable debug logging

## System administration
These commands must be run as root:

    keyrings-efile check-services        # report systemd services which use keyrings.efile
    keyrings-efile check-services --all  # include services which don't
    keyrings-efile convert-all           # convert old passwords of all users

### check-services
Nothing is changed, and programs used by services are not run. Results are:

| Result | Meaning |
|---|---|
| USES | *keyrings.efile* is referred to, or is installed and *keyring* is imported by the service or its modules |
| installed | *keyrings.efile* is available to the service, but no import of *keyring* was found |
| unknown | could not be determined, for example containers, or files root can't read on NFS |

Results are based on examining files, so they could be wrong if, for example, modules are imported dynamically,
an *EnvironmentFile* is used, or Python is embedded in another program. User services (*systemctl --user*) are not checked.

### convert-all
Converts passwords in */var/tmp/.efilepassword*, stored by versions before 5.0, as the user who owns them. Old files
are not changed, so services using earlier versions continue to work. However, passwords set by an earlier version
after conversion are not seen by version 5.0. Upgrade services before changing passwords. May be run repeatedly.
