class MigrateError(Exception):
    """An error carrying a message meant for the end user.

    The core raises it instead of terminating the process: the UI (CLI or GUI)
    decides how to show it. This keeps the logic reusable.
    """
