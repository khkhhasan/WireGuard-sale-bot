"""Small compatibility helpers for Python 3.10+."""

from datetime import timezone

# datetime.UTC was added in Python 3.11. Keeping the alias here lets the
# application also run on Ubuntu releases that ship Python 3.10.
UTC = timezone.utc
