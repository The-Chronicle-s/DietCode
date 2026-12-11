from pathlib import Path
from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).parent / "app.py")


def test_streamlit_ui_journey():
    at = AppTest.from_file(APP_PATH, default_timeout=20)
    at.run()
    assert not at.exception, f"Initial app render failed: {at.exception}"

    # Scenario A: Fresh start must be EMPTY (no demo leakage!)
    ds_init = at.session_state["active_dataset_summary"]
    assert ds_init["source_mode"] == "EMPTY", ds_init
    assert ds_init["header_status"] == "NO DATASET", ds_init
    assert ds_init["questions_count"] == 0 and ds_init["centers_count"] == 0, ds_init
    start_btn = next(b for b in at.button if b.label == "Start Investigation")
    assert start_btn.disabled is True, "Start Investigation must be disabled in EMPTY state"

    # Scenario B: Explicitly select USE LOCAL DEMONSTRATION DATASET
    demo_cb = next(c for c in at.checkbox if c.label == "USE LOCAL DEMONSTRATION DATASET")
    demo_cb.set_value(True).run()
    assert not at.exception
    ds_demo = at.session_state["active_dataset_summary"]
    assert ds_demo["source_mode"] == "LOCAL_DEMO_DEFAULT"
    assert ds_demo["header_status"] == "DEMO DATA"
    assert ds_demo["exam_ids"] == ["EXAM-2026-DEMO"] and ds_demo["session_ids"] == ["SESSION-1"]
    assert ds_demo["questions_count"] == 15 and ds_demo["centers_count"] == 5

    # Switch to Paste text mode (radio[1]: Document Input Mode)
    at.radio[1].set_value("Paste text").run()
    assert not at.exception

    # Enter leaked text matching questions 7 and 8 in bundled questions.json
    leaked_sample = (
        "Which law of thermodynamics states that the total entropy of an isolated system can never decrease over time?\n"
        "What is the SI unit of electrical resistance used in Ohm's law?"
    )
    at.text_area[0].set_value(leaked_sample).run()
    assert not at.exception

    # Click Start Investigation
    start_btn = next(b for b in at.button if b.label == "Start Investigation")
    assert start_btn.disabled is False
    start_btn.click().run()
    assert not at.exception, f"Investigation run failed: {at.exception}"
    assert "last_result" in at.session_state, "Expected last_result in session_state"

    res = at.session_state["last_result"]
    assert res["doc_match"]["matched_count"] >= 2
    assert res["pdf_bytes"].startswith(b"%PDF-") and res["pdf_bytes"].rstrip().endswith(b"%%EOF")

    # Navigate through all 5 sections cleanly
    for section in [
        "Investigation Results",
        "Evidence and Reports",
        "Dataset Management",
        "System Information",
        "New Investigation",
    ]:
        at.radio[0].set_value(section).run()
        assert not at.exception, f"Navigation to {section} failed: {at.exception}"

    # Scenario H: Click Start New Investigation -> clears results & returns to EMPTY
    reset_btn = next(b for b in at.button if b.label == "Start New Investigation")
    reset_btn.click().run()
    assert not at.exception
    assert "last_result" not in at.session_state, "Expected last_result cleared after reset"
    ds_after = at.session_state["active_dataset_summary"]
    assert ds_after["source_mode"] == "EMPTY" and ds_after["questions_count"] == 0

    print("PASS: Streamlit AppTest full UI journey (EMPTY start -> explicit DEMO -> investigate -> 5 tabs -> reset to EMPTY)")


if __name__ == "__main__":
    test_streamlit_ui_journey()
