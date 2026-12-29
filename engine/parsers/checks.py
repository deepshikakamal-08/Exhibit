"""Small strict checks shared by the parsers. Log content is untrusted."""
import ipaddress


def ip(text):
    return str(ipaddress.ip_address(text))


def port(text):
    number = int(text)
    if not 0 <= number <= 65535:
        raise ValueError("port out of range")
    return number
