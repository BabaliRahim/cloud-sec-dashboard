from backend.services import findings

def test_save_and_get():
    item = findings.save("IAM", "Root account without MFA", "High")
    all_items = findings.get_all()
    assert any(getattr(i, "id", None) == item.id for i in all_items)
