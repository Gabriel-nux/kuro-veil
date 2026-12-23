import pytest

from kuro_veil import validators as v


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111111",
        "4111 1111 1111 1111",
        "5555-5555-5555-4444",
        "378282246310005",
        "30569309025904",
        "6011111111111117",
        "3530111333300000",
    ],
)
def test_valid_cards(number):
    assert v.is_card(number)


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111112",
        "0000000000000000",
        "4444444444444444",
        "1766500000008",  # epoch in milliseconds, passes Luhn
        "20261223143000123",
        "",
    ],
)
def test_invalid_cards(number):
    assert not v.is_card(number)


def test_epoch_milliseconds_that_pass_luhn_are_rejected():
    passing = [n for n in range(1766500000000, 1766500000200) if v.luhn_checksum_ok(str(n))]
    assert len(passing) == 20
    assert not any(v.is_card(str(n)) for n in passing)


@pytest.mark.parametrize("cpf", ["529.982.247-25", "52998224725", "111.444.777-35"])
def test_valid_cpf(cpf):
    assert v.is_cpf(cpf)


@pytest.mark.parametrize(
    "cpf", ["529.982.247-26", "529.982.247-15", "5299822472", "", *(str(d) * 11 for d in range(10))]
)
def test_invalid_cpf(cpf):
    assert not v.is_cpf(cpf)


@pytest.mark.parametrize("cnpj", ["11.222.333/0001-81", "11222333000181", "12.ABC.345/01DE-35"])
def test_valid_cnpj(cnpj):
    assert v.is_cnpj(cnpj)


@pytest.mark.parametrize(
    "cnpj", ["11.222.333/0001-82", "11.222.333/0001-91", "00000000000000", "12.ABC.345/01DE-3A", ""]
)
def test_invalid_cnpj(cnpj):
    assert not v.is_cnpj(cnpj)


def test_compact_timestamps_are_not_cnpj():
    stamps = [f"20261223{h:02}{m:02}43" for h in range(1, 24) for m in range(60)]
    lookalikes = [s for s in stamps if v.is_cnpj(s)]
    assert lookalikes
    assert not any(v.is_bare_cnpj(s) for s in lookalikes)


def test_head_office_cnpj_wins_over_timestamp_shape():
    base = "201205150001"
    number = next(base + f"{d:02}" for d in range(100) if v.is_cnpj(base + f"{d:02}"))
    assert v.is_bare_cnpj(number)


@pytest.mark.parametrize("ip", ["10.0.0.1", "8.8.8.8", "2001:db8::1", "::ffff:10.0.0.1"])
def test_reported_ips(ip):
    assert v.is_public_or_private_ip(ip)


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "::", "1.2.3"])
def test_ignored_ips(ip):
    assert not v.is_public_or_private_ip(ip)
