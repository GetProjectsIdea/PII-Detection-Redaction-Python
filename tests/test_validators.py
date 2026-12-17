import datetime as dt

import pytest

from piiscan import validators as v


@pytest.mark.parametrize("n", ["4111111111111111", "4111 1111 1111 1111", "5555555555554444", "378282246310005",
                               "6011111111111117", "4000056655665556", "2223003122003222", "4012888888881881"])
def test_card_valid(n):
    assert v.card_ok(n)


@pytest.mark.parametrize("n", ["4111111111111112", "1234567890123456", "0000000000000000", "4444444444444444",
                               "411111111111", "41111111111111111111", "9111111111111111", "abcd"])
def test_card_invalid(n):
    assert not v.card_ok(n)


def test_luhn_basic():
    assert v.luhn_ok("79927398713")
    assert not v.luhn_ok("79927398710")
    assert not v.luhn_ok("")


@pytest.mark.parametrize("iban", ["GB82WEST12345698765432", "GB82 WEST 1234 5698 7654 32", "DE89370400440532013000",
                                  "FR1420041010050500013M02606", "NL91ABNA0417164300", "IE29AIBK93115212345678",
                                  "de89 3704 0044 0532 0130 00"])
def test_iban_valid(iban):
    assert v.iban_ok(iban)


@pytest.mark.parametrize("iban", ["GB82WEST12345698765433", "GB82WEST1234569876543", "XX82WEST12345698765432",
                                  "DE8937040044053201300", "NL91ABNA041716430X", "GB00", ""])
def test_iban_invalid(iban):
    assert not v.iban_ok(iban)


@pytest.mark.parametrize("nino", ["AB123456C", "AB 12 34 56 C", "JK482915B", "ce123456d"])
def test_nino_valid(nino):
    assert v.nino_ok(nino)


@pytest.mark.parametrize("nino", ["QQ123456A",  # HMRC example prefix: Q is never used
                                  "DA123456A", "AD123456A", "AO123456A", "GB123456A", "BG123456A", "NK123456A",
                                  "TN123456A", "ZZ123456A", "AB123456E", "AB12345C", "A1234567C"])
def test_nino_invalid(nino):
    assert not v.nino_ok(nino)


@pytest.mark.parametrize("ssn,ok", [("123-45-6789", True), ("512 34 8765", True), ("000-12-3456", False),
                                    ("666-12-3456", False), ("900-12-3456", False), ("123-00-4567", False),
                                    ("123-45-0000", False), ("12-345-678", False)])
def test_ssn(ssn, ok):
    assert v.ssn_ok(ssn) is ok


SPECIMEN = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"


def test_mrz_specimen_valid():
    assert v.mrz_td3_ok(SPECIMEN)


def test_mrz_check_digit_values():
    assert v.mrz_check_digit("L898902C3") == 6
    assert v.mrz_check_digit("740812") == 2
    assert v.mrz_check_digit("120415") == 9


@pytest.mark.parametrize("pos", [9, 19, 27, 43])
def test_mrz_bad_check_digit(pos):
    bad = SPECIMEN[:pos] + str((int(SPECIMEN[pos]) + 1) % 10) + SPECIMEN[pos + 1:]
    assert not v.mrz_td3_ok(bad)


def test_mrz_wrong_length():
    assert not v.mrz_td3_ok(SPECIMEN[:-1])
    assert not v.mrz_td3_ok(SPECIMEN.lower())


def test_date_ok():
    today = dt.date(2026, 12, 17)
    assert v.date_ok(1994, 7, 19, today)
    assert v.date_ok(2000, 2, 29, today)
    assert not v.date_ok(2001, 2, 29, today)
    assert not v.date_ok(1899, 12, 31, today)
    assert not v.date_ok(2030, 1, 1, today)
    assert not v.date_ok(1990, 13, 1, today)


@pytest.mark.parametrize("ip,ok", [("203.0.113.42", True), ("10.0.0.5", True), ("127.0.0.1", False), ("0.0.0.0", False),
                                   ("169.254.1.1", False), ("224.0.0.1", False), ("255.255.255.255", False),
                                   ("256.1.1.1", False), ("1.2.3", False)])
def test_ipv4(ip, ok):
    assert v.ipv4_ok(ip) is ok


@pytest.mark.parametrize("p,ok", [("+44 7700 900123", True), ("020 7946 0321", True), ("(202) 555-0143", True),
                                  ("123456789", False), ("0000000000", False), ("+1 111 111 1111", False), ("1" * 16, False)])
def test_phone(p, ok):
    assert v.phone_ok(p) is ok


@pytest.mark.parametrize("e,ok", [("a@example.com", True), ("first.last+tag@sub.example.co.uk", True),
                                  (".a@example.com", False), ("a..b@example.com", False), ("a@localhost", False),
                                  ("a@-bad.example.com", False), ("a@example.c0m", False), ("x" * 65 + "@example.com", False)])
def test_email(e, ok):
    assert v.email_ok(e) is ok


@pytest.mark.parametrize("pc,ok", [("EC1A 1BB", True), ("W1A 0AX", True), ("M1 1AE", True), ("B33 8TH", True),
                                   ("CR2 6XH", True), ("DN55 1PT", True), ("QQ1 1AA", False), ("EC1A 1CB", False), ("12345", False)])
def test_postcode(pc, ok):
    assert v.uk_postcode_ok(pc) is ok


def test_digits():
    assert v.digits("+44 (0)20-7946") == "440207946"
