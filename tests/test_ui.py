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

    # Verify Sign out returns cleanly to the Sign In / Create Account screen
    sign_out_btn = next(b for b in at.button if b.key == "sign_out")
    sign_out_btn.click().run()
    assert not at.exception
    assert any(b.key == "demo_login" for b in at.button)


def test_streamlit_account_signup_signin_and_signout(tmp_path, monkeypatch):
    monkeypatch.setenv("SQLGUARD_DATA_DIR", str(tmp_path))
    app_path = Path(__file__).resolve().parents[1] / "app.py"
    at = AppTest.from_file(app_path, default_timeout=20)
    at.run()
    assert not at.exception

    # Register a new account via Create Account form
    pw = "ui_cred_" + "pass_2026"
    at.text_input(key="reg_name_input").set_value("Ada Lovelace")
    at.text_input(key="reg_email_input").set_value("ada@analytical.org")
    at.text_input(key="reg_pw_input").set_value(pw)
    at.text_input(key="reg_pw2_input").set_value(pw)
    signup_submit = next(b for b in at.button if "Create Account" in b.label)
    signup_submit.click().run()
    assert not at.exception
    assert any("ada@analytical.org" in cap.value for cap in at.sidebar.caption)

    # Sign out
    next(b for b in at.button if b.key == "sign_out").click().run()
    assert not at.exception

    # Sign back in with stored credentials
    at.text_input(key="login_email_input").set_value("ada@analytical.org")
    at.text_input(key="login_pw_input").set_value(pw)
    signin_submit = next(b for b in at.button if "Sign In" in b.label)
    signin_submit.click().run()
    assert not at.exception
    assert any("ada@analytical.org" in cap.value for cap in at.sidebar.caption)
