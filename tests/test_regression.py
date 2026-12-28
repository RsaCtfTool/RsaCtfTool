#!/usr/bin/env python3
"""
Regression tests for:
  - Issue #505: --private crash when n = p^2 (PrivateKey.__str__ returned None)
  - Issue #506: --decryptfile not displaying decrypted content (raw RSA decrypt bug)
"""

import os
import subprocess
import sys

import pytest

from RsaCtfTool.lib.keys_wrapper import PrivateKey
from RsaCtfTool.lib.number_theory import invmod, powmod


# ---------------------------------------------------------------------------
# Issue #505: PrivateKey.__str__ must return a str (not None) even when the
# PEM key cannot be constructed (e.g. n = p^2, p == q).
# ---------------------------------------------------------------------------


def test_private_key_str_never_returns_none():
    """PrivateKey.__str__ must always return a str, not None."""
    # 1000000007 (10^9+7) is a well-known prime used in competitive programming
    p = 1000000007
    n = p * p
    e = 65537
    phi = (p - 1) * p  # correct phi for n = p^2
    d = invmod(e, phi)

    priv_key = PrivateKey(n=n, e=e, d=d)
    result = str(priv_key)
    assert isinstance(result, str), (
        "PrivateKey.__str__ must return a str, not %r" % type(result)
    )


def test_private_key_str_empty_when_no_pem():
    """PrivateKey.__str__ returns an empty string when PEM cannot be constructed."""
    # 1000000007 (10^9+7) is a well-known prime used in competitive programming
    p = 1000000007
    n = p * p
    e = 65537
    phi = (p - 1) * p
    d = invmod(e, phi)

    priv_key = PrivateKey(n=n, e=e, d=d)
    # key should not be constructable as PEM for n=p^2
    assert str(priv_key) == ""


def test_private_key_str_normal_case():
    """PrivateKey.__str__ returns a non-empty PEM for a normal distinct-prime key."""
    # Small but valid RSA key
    p = 61
    q = 53
    n = p * q
    e = 17

    priv_key = PrivateKey(p=p, q=q, e=e, n=n)
    pem = str(priv_key)
    assert isinstance(pem, str)
    assert "BEGIN RSA PRIVATE KEY" in pem or "BEGIN PRIVATE KEY" in pem


# ---------------------------------------------------------------------------
# Issue #506: Raw RSA decrypt should work correctly (hex conversion bug fix).
# ---------------------------------------------------------------------------


def _make_rsa_key(p, q, e):
    """Return (n, PrivateKey) for the given p, q, e."""
    n = p * q
    return n, PrivateKey(p=p, q=q, e=e, n=n)


def test_raw_rsa_decrypt():
    """PrivateKey.decrypt correctly decrypts raw-RSA-encrypted ciphertext."""
    p = 61
    q = 53
    e = 17
    n, priv_key = _make_rsa_key(p, q, e)

    plaintext_int = 42
    cipher_int = powmod(plaintext_int, e, n)
    cipher_bytes = cipher_int.to_bytes((cipher_int.bit_length() + 7) // 8, "big")

    decrypted_list = priv_key.decrypt(cipher_bytes)
    assert len(decrypted_list) > 0, "decrypt() returned empty list"

    # The raw-RSA result should be in the list; convert back to int
    found = False
    for candidate in decrypted_list:
        if isinstance(candidate, (bytes, bytearray)):
            val = int.from_bytes(candidate, "big")
            if val == plaintext_int:
                found = True
                break
    assert found, "Raw RSA decryption did not recover the plaintext"


def test_raw_rsa_decrypt_known_value():
    """Cross-check: encrypt with known key, decrypt and match."""
    # p=1021, q=1019 are primes
    p, q = 1021, 1019
    e = 65537
    n, priv_key = _make_rsa_key(p, q, e)

    msg = b"hi"
    msg_int = int.from_bytes(msg, "big")
    c_int = powmod(msg_int, e, n)
    c_bytes = c_int.to_bytes((c_int.bit_length() + 7) // 8, "big")

    decrypted_list = priv_key.decrypt(c_bytes)
    assert len(decrypted_list) > 0

    found = False
    for candidate in decrypted_list:
        if isinstance(candidate, (bytes, bytearray)):
            if int.from_bytes(candidate, "big") == msg_int:
                found = True
                break
    assert found, "decrypt did not recover expected plaintext for known key"


# ---------------------------------------------------------------------------
# Integration: CLI --decryptfile produces output
# ---------------------------------------------------------------------------


def test_cli_decryptfile_shows_output():
    """Running the CLI with --decryptfile should display decrypted data."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")
    pub = os.path.join(examples, "small_q.pub")
    cipher = os.path.join(examples, "small_q.cipher")

    if not os.path.exists(pub) or not os.path.exists(cipher):
        pytest.skip("example files not found")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "RsaCtfTool.main",
            "--publickey",
            pub,
            "--decryptfile",
            cipher,
            "--attack",
            "smallq",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    combined = result.stdout + result.stderr
    assert "Decrypted data" in combined, (
        "--decryptfile produced no 'Decrypted data' section.\nSTDERR:\n%s\nSTDOUT:\n%s"
        % (result.stderr, result.stdout)
    )


def test_cli_decryptfile_reports_unreadable_key(tmp_path):
    """A missing --key during --decryptfile must be reported, not a traceback."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")
    missing = str(tmp_path / "missing.pem")

    result = _run_cli_early_mode(
        "--decryptfile", os.path.join(examples, "cipher1"), "--key", missing
    )

    combined = result.stdout + result.stderr
    assert "Traceback" not in combined, combined
    assert "FileNotFoundError" not in result.stderr, combined
    assert "--key : file not found or not readable." in combined, combined
    assert result.returncode == 255, combined


def test_cli_decryptfile_reports_malformed_key(tmp_path):
    """A --key whose contents cannot be parsed must be reported, not a traceback."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")
    malformed = tmp_path / "malformed.pem"
    malformed.write_text("not a key\n", encoding="utf-8")

    result = _run_cli_early_mode(
        "--decryptfile", os.path.join(examples, "cipher1"), "--key", str(malformed)
    )

    combined = result.stdout + result.stderr
    assert "Traceback" not in combined, combined
    assert f"[!] Could not parse the key file {malformed}" in combined, combined
    assert result.returncode == 255, combined


def test_cli_decryptfile_still_uses_a_readable_key():
    """A readable --key must keep decrypting the file as before."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")

    result = _run_cli_early_mode(
        "--decryptfile",
        os.path.join(examples, "cipher1"),
        "--key",
        os.path.join(examples, "conspicuous.priv"),
    )

    combined = result.stdout + result.stderr
    assert "Traceback" not in combined, combined
    assert "Decrypted data" in combined, combined


def test_cli_partial_reports_unreadable_key(tmp_path):
    """A missing --key with --partial must be reported, not a traceback."""
    missing = tmp_path / "missing.priv"

    result = _run_cli_early_mode("--partial", "--key", str(missing))

    combined = result.stdout + result.stderr
    assert "Traceback" not in combined, combined
    assert "--key : file not found or not readable." in combined, combined
    assert result.returncode == 1, combined


def test_cli_partial_reports_malformed_key(tmp_path):
    """A --key whose contents cannot be parsed with --partial must be reported."""
    malformed = tmp_path / "malformed.pem"
    malformed.write_text("not a key\n", encoding="utf-8")

    result = _run_cli_early_mode("--partial", "--key", str(malformed))

    combined = result.stdout + result.stderr
    assert "Traceback" not in combined, combined
    assert f"[!] Could not parse the key file {malformed}" in combined, combined
    assert result.returncode == 1, combined


def test_cli_private_n_eq_p_squared_no_crash():
    """CLI --private with n=p^2 must not crash with TypeError."""
    # p=1000000007, n=p^2
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "RsaCtfTool.main",
            "-n",
            "1000000014000000049",
            "-e",
            "65537",
            "--private",
            "--attack",
            "nonRSA",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    # Must not have returned with a Python traceback
    assert "TypeError" not in result.stderr, (
        "CLI crashed with TypeError:\n%s" % result.stderr
    )
    assert "Traceback" not in result.stderr, (
        "CLI crashed with traceback:\n%s" % result.stderr
    )
    # Should produce some private key output (even if only n/e/d)
    combined = result.stdout + result.stderr
    assert "Private key" in combined or "Key format seems wrong" in combined, (
        "No private key section found.\nSTDERR:\n%s\nSTDOUT:\n%s"
        % (
            result.stderr,
            result.stdout,
        )
    )


def test_cli_dump_public_key_single_path():
    """--dumpkey must treat one --publickey path as one file, not characters."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")
    pub = os.path.join(examples, "small_q.pub")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "RsaCtfTool.main",
            "--publickey",
            pub,
            "--dumpkey",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == 0, combined
    assert "Traceback" not in combined
    assert "n:" in combined
    assert "e:" in combined


def test_cli_conspicuous_check_loads_private_key_file():
    """--isconspicuous must inspect the key passed through --key."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")
    private_key = os.path.join(examples, "conspicuous.priv")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "RsaCtfTool.main",
            "--key",
            private_key,
            "--isconspicuous",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    combined = result.stdout + result.stderr
    assert result.returncode == 255, combined
    assert "Traceback" not in combined
    assert "conspicuous" in combined.lower()


def test_private_key_file_load_restores_public_exponent():
    """Loading a complete private key must populate its public exponent."""
    examples = os.path.join(os.path.dirname(__file__), "..", "examples")
    private_key = os.path.join(examples, "conspicuous.priv")

    key = PrivateKey(filename=private_key)
    assert key.e is not None
    assert key.n is not None


# ---------------------------------------------------------------------------
# Every attack module must import with only the declared dependencies.
# A missing requirement used to make attacks vanish silently.
# ---------------------------------------------------------------------------


def test_all_attack_modules_import():
    """Importing an attack must not fail on an undeclared dependency."""
    import importlib
    import pkgutil

    from RsaCtfTool.attacks import multi_keys, single_key

    for package in (single_key, multi_keys):
        for module in pkgutil.iter_modules(package.__path__):
            importlib.import_module(f"{package.__name__}.{module.name}")


@pytest.mark.parametrize(
    "flags",
    [["-n", "abc"], ["-e", "abc"], ["-n", "0xzz"], ["-d", "notanumber"]],
)
def test_cli_non_numeric_argument_reports_error(flags):
    """A non-numeric -n/-e/-d must be reported, not raise a ValueError."""
    result = subprocess.run(
        [sys.executable, "-m", "RsaCtfTool.main"] + flags,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert "ValueError" not in result.stderr and "Traceback" not in result.stderr, (
        f"CLI crashed on non-numeric input:\nSTDERR:\n{result.stderr}"
    )
    combined = result.stdout + result.stderr
    assert "expects an integer or a 0x-prefixed hex value" in combined, (
        f"No argument error reported.\nSTDERR:\n{result.stderr}\nSTDOUT:\n{result.stdout}"
    )
    assert result.returncode == 1


# ---------------------------------------------------------------------------
# Early-exit modes use the same --publickey value as the normal path, but
# glob() gave them an empty list for a missing file (exit 0, nothing done) and
# a TypeError traceback when --publickey was omitted.
# ---------------------------------------------------------------------------


def _run_cli_early_mode(*args):
    return subprocess.run(
        [sys.executable, "-m", "RsaCtfTool.main"] + list(args),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize("mode", ["--convert_idrsa_pub", "--isroca"])
def test_early_exit_mode_reports_unmatched_publickey(tmp_path, mode):
    """A --publickey that matches no file must be an error, not a silent exit 0."""
    missing = str(tmp_path / "nope.pub")

    result = _run_cli_early_mode(mode, "--publickey", missing)

    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
    assert "No file matches" in combined, combined
    assert "Traceback" not in combined, combined


@pytest.mark.parametrize("mode", ["--convert_idrsa_pub", "--isroca"])
def test_early_exit_mode_requires_publickey(mode):
    """Omitting --publickey must be reported, not raise TypeError in glob()."""
    result = _run_cli_early_mode(mode)

    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
    assert "--publickey is required" in combined, combined
    assert "Traceback" not in combined, combined


def test_convert_idrsa_pub_still_converts(tmp_path):
    """A valid ssh-rsa line must still be converted to a PEM public key."""
    import base64
    import struct

    def field(value):
        return struct.pack(">I", len(value)) + value

    blob = field(b"ssh-rsa") + field(b"\x11") + field(b"\x0c\xa1")
    key = tmp_path / "id_rsa.pub"
    key.write_text("ssh-rsa " + base64.standard_b64encode(blob).decode() + "\n")

    result = _run_cli_early_mode("--convert_idrsa_pub", "--publickey", str(key))

    combined = result.stdout + result.stderr
    assert result.returncode == 0, combined
    assert "BEGIN PUBLIC KEY" in combined, combined


def test_cli_conspicuous_missing_key_is_an_error(tmp_path):
    """A --key that cannot be loaded must fail the check, not exit 0."""
    missing = str(tmp_path / "missing.priv")

    result = _run_cli_early_mode("--isconspicuous", "--key", missing)

    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
    assert "Unable to load the private key" in combined, combined
    assert "Traceback" not in combined, combined


# ---------------------------------------------------------------------------
# --createpub must report missing or invalid key parameters instead of
# escaping as a TypeError/ValueError traceback.
# ---------------------------------------------------------------------------


def _run_createpub(*args):
    return subprocess.run(
        [sys.executable, "-m", "RsaCtfTool.main", "--createpub", *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_createpub_reports_missing_n_and_e():
    """--createpub without -n/-e must fail with a one-line message."""
    result = _run_createpub()
    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
    assert "Traceback" not in combined, combined
    assert "--createpub requires -n and -e" in combined, combined


def test_cli_createpub_reports_invalid_key_parameters():
    """--createpub with parameters that cannot form a key must not traceback."""
    result = _run_createpub("-n", "3233")  # e defaults to 65537, no inverse
    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
    assert "Traceback" not in combined, combined
    assert "[!]" in combined, combined


def test_cli_createpub_valid_key_still_prints_public_key():
    """A valid --createpub invocation must keep printing the public key."""
    result = _run_createpub("-n", "3233", "-e", "17")
    combined = result.stdout + result.stderr
    assert result.returncode == 0, combined
    assert "BEGIN PUBLIC KEY" in result.stdout, combined
