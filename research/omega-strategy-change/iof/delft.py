"""Distinguish menu labels from street selection. Manual review only."""
import unicodedata


def norm(s):
    if type(s) is not str or not s.strip():
        raise ValueError('label')
    return unicodedata.normalize('NFC',s).casefold()


def compare(owner, target, sessions):
    """Ordered (original row ordinal, visible text) pairs, after manual frame review."""
    if owner == target or len(sessions) != 2:
        raise ValueError('owner and target; two distinct sessions needed')
    outcomes = []
    for total, rows in sessions:
        if type(total) is not int or total < 0:
            raise ValueError('total')
        seen = {}
        for rank, text in rows:
            if type(rank) is not int or not 0 <= rank < total:
                raise ValueError('rank')
            label = norm(text)
            if rank in seen and seen[rank] != label:
                raise ValueError('inconsistent overlap')
            seen[rank] = label
        if not seen or len(seen) != total:
            return 'UNKNOWN'
        outcomes.append(tuple(seen[i] for i in range(total)))
    if outcomes[0] != outcomes[1]:
        return 'UNSTABLE'
    return 'LABEL_PRESENT' if norm(target) in outcomes[0] else 'LABEL_NOT_VISIBLE'


def delft(forward, reverse):
    return (compare('OUDE DELFT','BAGIJN HOF',forward),
            compare('BAGIJNHOF','OUDE DELFT',reverse))
