from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_streamlit_enterprise_ui_flows_without_errors(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_DATA_DIR", str(tmp_path))
    app_path = Path(__file__).resolve().parents[1] / "app.py"
    at = AppTest.from_file(app_path, default_timeout=20)
    at.run()
    assert not at.exception

    # Click demo workspace launch button
    demo_btn = next(b for b in at.button if b.key == "demo_login")
    demo_btn.click().run()
    assert not at.exception

    # Trigger one-click preset test case in 01 SQL Workspace
    quick_btn = next(b for b in at.button if b.key == "quick_Requested country filter omitted")
    quick_btn.click().run()
    assert not at.exception
    assert any(m.label == "Suspect clause" and m.value == "WHERE" for m in at.metric)

    # Verify 02 Dashboard reflects the real recorded run
    nav = next(r for r in at.radio if r.key == "workspace_section")
    nav.set_value("02  Dashboard").run()
    assert not at.exception
    assert any(m.label == "Total Validated" and m.value == "1" for m in at.metric)

    # Verify 03 Security Center
    nav = next(r for r in at.radio if r.key == "workspace_section")
    nav.set_value("03  Security Center").run()
    assert not at.exception

    # Verify 04 Analytics
    nav = next(r for r in at.radio if r.key == "workspace_section")
    nav.set_value("04  Analytics").run()
    assert not at.exception

    # Verify 05 Administration
    nav = next(r for r in at.radio if r.key == "workspace_section")
    nav.set_value("05  Administration").run()
    assert not at.exception
