class KuroVeilError(Exception):
    """An expected failure whose message is safe to show."""


class Blocked(Exception):
    """The event cannot be approved. It never says why, since the reason could quote the input."""


class Sensitive(Blocked):
    """Something was found. Any other refusal means that not everything could be checked."""
