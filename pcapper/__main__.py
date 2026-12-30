import sys

if __name__ == "__main__":
    if sys.version_info < (3, 10):  # later ones did it before anything was imported
        from . import _leave_the_current_folder

        _leave_the_current_folder()

    from .cli import main

    raise SystemExit(main())
