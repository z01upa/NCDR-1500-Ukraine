# Can incoming identity determine outgoing storage mode?

For each target RD, preserve the full multiset of explicit incoming (owner RD, packed S4) pairs, including duplicates, **within** one database. Ignore targets with no explicit inbound evidence. A mixed group contains at least one nonzero-pointer explicit and one high-bit zero-pointer implicit target with an identical multiset. The tuple at right is a witness (number of observations, implicit RD, explicit RD). Counts refer to groups, not roads, returned items or menu sizes.

    BNLZ (225, 97, (8, 251817, 252456))
    CEZ (1539, 664, (10, 1278975, 1278934))
    SCZ (520, 251, (12, 1093363, 1093364))

The second column counts mixed groups with at least two observations. Even matching every pair does not determine the storage mode: incoming-only reconstruction fails. Other RD attributes, road identity and rules of the stock resolver are not tested. No list is generated. Retain the Delft two-direction procedure in the previous release; a partial list remains unknown. Native acceptance unresolved.

Set PYTHONPATH to the directory containing ncdr_mac, run python3 -B witness.py DB/BNLZ DB/CEZ DB/SCZ with separate original DB paths as needed, compare against WITNESS.txt, and run python3 -B -m unittest test_witness from here. Private inputs are not included.
