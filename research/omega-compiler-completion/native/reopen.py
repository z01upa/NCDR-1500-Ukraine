"""Extend drawn_capture with same-query cold/reopen checks. No device access."""
import sys, json
from pathlib import Path
from drawn_capture import audit, norm
from stationary import check_receipt, contract, need


def review(doc, raw, menu, frames):
    need(len(frames) == 2, 'two frames required')
    result = audit(doc, raw, menu, frames)
    first, second = [m['source_event'] for m in menu]
    need(first['session'] != second['session'], 'same session')
    need(first['selection'] == second['selection'], 'different queries')
    need(first['total_count'] == second['total_count'], 'changed declared total')
    for row in (first, second):
        need(type(row['visible_rows']) is list, 'not a list')
    pages = [tuple(map(norm, row['visible_rows'])) for row in (first, second)]
    complete = all(len(p) == first['total_count'] for p in pages)
    if complete:
        need(pages[0] == pages[1], 'changed full list or order')
    result.update(complete_list_comparison=complete, visible_rows_match=pages[0] == pages[1],
                  review='MANUAL_REVIEW', status='NO_GO', native_accepted=False)
    return result


def main(iso, receipt, log, setup, menu, cold, reopen):
    doc = json.loads(receipt.read_bytes())
    raw = log.read_bytes()
    check_receipt(contract(iso), doc, log, setup)
    need(log.read_bytes() == raw, 'recording changed')
    return review(doc, raw, json.loads(menu.read_bytes()), [cold.read_bytes(), reopen.read_bytes()])


if __name__ == '__main__':
    try:
        print(json.dumps(main(*map(Path, sys.argv[1:]))))
    except (OSError, TypeError, ValueError, IndexError, KeyError, AttributeError) as exc:
        print('NO_GO: manual review required; evidence rejected:', exc)
    sys.exit(3)
