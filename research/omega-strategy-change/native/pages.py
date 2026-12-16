"""Offline review of ordered overlapping menu pages, not acceptance."""
from unicodedata import normalize


def review(pages, total, target, *, first_seen=False, last_seen=False):
    """Input: visible_rows arrays for one session/query; do not mix directions."""
    def key(s):
        if not isinstance(s, str) or not s.strip():
            raise ValueError('missing label')
        return normalize('NFC', s).casefold()
    wanted = key(target)
    if total is not None and (type(total) is not int or total < 0):
        raise ValueError('invalid declared total')
    seen, previous = [], []
    for page in pages:
        if type(page) is not list or not page:
            raise ValueError('empty or invalid page')
        rows = list(map(key, page))
        overlap = 0
        if previous:
            matches = [n for n in range(1, min(len(previous), len(rows))+1)
                       if previous[-n:] == rows[:n]]
            if len(matches) != 1 or matches[0] == len(rows):
                raise ValueError('gap, ambiguous overlap or no progress')
            overlap = matches[0]
        seen.extend(rows[overlap:])
        if len(set(seen)) != len(seen):
            raise ValueError('duplicate label: require manual disambiguation')
        previous = rows
    if total is not None and len(seen) > total:
        raise ValueError('count exceeded')
    complete = bool(seen) and first_seen is True and last_seen is True and total == len(seen)
    return 'VISIBLE' if wanted in seen else 'NOT_LISTED' if complete else 'UNKNOWN'
