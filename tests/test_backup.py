import pytest
import desktop.backup as mod

CASES = [
    ("bkp_result_verify", (1,)),
    ("bkp_remote_redundant", (1,)),
    ("bkp_background_thread", (1,)),
    ("bkp_atomic_write", (1,)),
    ("bkp_integrity_check", (1,)),
    ("bkp_credential_migrate", (1,)),
    ("load_backup", (1,)),
    ("build_backup", (1,)),
    ("render_backup", (1,)),
    ("validate_backup", (1,)),
    ("metrics_backup", (1,)),
    ("audit_backup", (1,)),
    ("fallback_backup", (1,)),
    ("determinism_backup", (1,)),
    ("replay_backup", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
