"""Evidence ledger and receipt-only bridge to H10 detached authoring."""
from hashlib import sha256

from abc_lab import compile_reviewed, verify_detached

FIELDS = (
    ("prefix_0_48", "observed", "RM_bulk_fetch_no_resolved_field_use", "unknown"),
    ("edition_text_from_48", "bounded_NUL_string", "RM_bulk_fetch_no_resolved_field_use",
     "TOC_db_and_publication_Version_text_only"),
    ("post_NUL_through_63", "edition_and_resource_variable", "RM_bulk_fetch_no_resolved_field_use", "unknown"),
    ("compat_64_80", "original_NUL_terminated_version", "RM_second_dot_prefix_comparison",
     "unknown_complete_field"),
    ("prefix_80_84", "observed_zero", "beyond_well_formed_RM_version_string", "unknown"),
    ("role_84_86", "LE16_28", "RM_bulk_fetch_no_resolved_field_use", "structural_constant"),
    ("size_86_90", "LE32_body_with_EOF", "RM_bulk_fetch_no_resolved_field_use", "structural_extent"),
    ("size_90_94", "LE32_body_with_EOF", "RM_bulk_fetch_no_resolved_field_use", "structural_extent"),
    ("repertoire_94_EOF_minus_1", "ordered_bytes", "NaviDB_raw_slice",
     "unknown_complete_order"),
    ("terminal_EOF_minus_1", "last_physical_byte", "excluded_from_NaviDB_slice", "unknown"),
)
GATES = ("native_prefix_authority", "complete_repertoire_order", "terminal_authority",
         "stock_initializer_acceptance")


def evidence_ledger():
    return [dict(span=span, shape=shape, bounded_observation=obs,
                 author_rule=rule, native_required=None)
            for span, shape, obs, rule in FIELDS]


def check_detached(order, terminal, storage, *, order_pin, storage_pin, reviewed_terminal):
    """Caller-supplied pins bind inputs, not provenance or native approval."""
    parts = compile_reviewed(order, terminal, storage, order_pin=order_pin,
                             storage_pin=storage_pin, reviewed_terminal=reviewed_terminal)
    verdict = verify_detached(parts, reviewed_order=order, reviewed_terminal=reviewed_terminal,
                              storage=storage)
    return {**verdict, "input_status": "caller_pinned_lab_only",
            "part_sha256": {name: sha256(blob).hexdigest() for name, blob in parts.items()
                            if blob is not None},
            "fields": evidence_ledger(), "blocked_gates": list(GATES)}


def require_full_authoring():
    raise ValueError("NO_GO: " + ", ".join(GATES))
