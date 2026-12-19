from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_streamlit_ui_flows_without_errors():
    app_path = Path(__file__).resolve().parents[1] / "app.py"
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception

    # Click demo workspace launch button
    demo_btn = next(b for b in at.button if b.key == "demo_login")
    demo_btn.click().run()
    assert not at.exception

    # Trigger one-click preset test case
    quick_btn = next(b for b in at.button if b.key == "quick_Requested country filter omitted")
    quick_btn.click().run()
    assert not at.exception
    assert any(m.label == "Suspect clause" and m.value == "WHERE" for m in at.metric)

    # Switch to Scenario Lab tab
    nav = next(r for r in at.radio if r.key == "workspace_section")
    nav.set_value("02  Scenario Lab").run()
    assert not at.exception

    # Switch to Benchmarks & Pipeline tab
    nav = next(r for r in at.radio if r.key == "workspace_section")
    nav.set_value("03  Benchmarks & Pipeline").run()
    assert not at.exception
