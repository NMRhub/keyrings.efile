"""Command line interface to manage passwords stored by keyrings.efile"""
import argparse
import logging
import sys
from importlib.metadata import version

from keyrings.efile import EncryptedFile, kef_logger, __version__
from keyrings_efile_cli.check_services import check_services
from keyrings_efile_cli.convert_all import convert_all


def _list(ef: EncryptedFile, args: argparse.Namespace) -> int:
    entries = ef.list_entries()
    if not entries:
        print("No stored entries")
        return 0
    width = max(len(service) for service, _ in entries)
    width = max(width, len('SERVICE'))
    print(f"{'SERVICE':<{width}}  USER")
    for service, user in entries:
        print(f"{service:<{width}}  {user}")
    return 0


def _show(ef: EncryptedFile, args: argparse.Namespace) -> int:
    password = ef.get_password(args.service, args.user)
    if password is None:
        print(f"No password stored for service {args.service} user {args.user}", file=sys.stderr)
        return 1
    print(password)
    return 0


def _delete(ef: EncryptedFile, args: argparse.Namespace) -> int:
    # don't decrypt, so entries which can't be decrypted may be deleted
    if (args.service, args.user) not in ef.list_entries():
        print(f"No password stored for service {args.service} user {args.user}", file=sys.stderr)
        return 1
    ef.delete_password(args.service, args.user)
    print(f"Deleted service {args.service} user {args.user}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='keyrings-efile',
                                     description="Manage passwords stored by keyrings.efile",
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument('-l', '--loglevel', default='WARN', help="Python logging level")
    parser.add_argument('--version', action='version',
                        version=f"%(prog)s {version('keyrings.efile.cli')} (keyrings.efile {__version__})")
    subparsers = parser.add_subparsers(dest='command', required=True)

    subparsers.add_parser('list', help="list stored services and users").set_defaults(func=_list)
    for name, func, help_text in (('show', _show, "display password for service and user"),
                                  ('delete', _delete, "delete entry for service and user")):
        sp = subparsers.add_parser(name, help=help_text)
        sp.add_argument('service', help="service name")
        sp.add_argument('user', help="user name")
        sp.set_defaults(func=func)
    subparsers.add_parser('convert-all', help="convert old passwords of all users to current format (root only)"
                          ).set_defaults(func=convert_all)
    sp = subparsers.add_parser('check-services',
                               help="report systemd services which use keyrings.efile (root only)")
    sp.add_argument('-a', '--all', action='store_true', help="include services which don't use it")
    sp.set_defaults(func=check_services)

    args = parser.parse_args(argv)
    logging.basicConfig()
    kef_logger.setLevel(getattr(logging, args.loglevel.upper()))
    return args.func(EncryptedFile(), args)


if __name__ == "__main__":
    sys.exit(main())
