# sb_signer.py — SignBoot v12.2: ky lai IPA bang chung chi Development (tu chu).
#
# Luong (theo siboot sign/codesign.py + bundle.py + zipwriter.py, chi hoc
# PHUONG PHAP, code viet lai 100% cua SignDev):
#   1) Giai nen IPA (zip) -> Payload/*.app; bo __MACOSX/ + file ._
#      AppleDouble + app Watch + _CodeSignature/ cu.
#   2) Viet lai CFBundleIdentifier (ca BGTask) ve App ID cua portal
#      (com.hoang.signdev), doi chieu voi application-identifier
#      trong profile; chep embedded.mobileprovision moi + .xcent.
#   3) Voi moi Mach-O trong .app (chinh + Frameworks + PlugIns, trong
#      ra ngoai): CodeDirectory 0x20400 (SHA-256, trang 16 KiB), slot
#      0 CodeDirectory / 1 Info / 2 Requirements that / 3 CodeResources
#      / 5 entitlements XML / 7 entitlements DER / 0x10000 CMS nam
#      trong BlobWrapper; requirement chi dinh dung CN cua cert; CMS
#      tu viet tay (khong dung `openssl cms -sign`) de co thuoc tinh
#      cdhash 1.2.840.113635.100.9.1/.2 + chuoi WWDR; ky 1 lan (tinh
#      truoc kich thuoc bang CMS trong), roi tu kiem tra lai.
#   4) Seal _CodeSignature/CodeResources (v1 SHA-1 + v2 SHA-256,
#      rules/rules2) cho tung bundle; dong goi lai bang zip writer
#      rieng: entry khong doi copy tho (giu symlink/mode/nen/ZIP64),
#      entry moi deflate muc 1.
#
# GHI CHU THAN THAT: code nay da tu test offline tren Mach-O tao bang
# tay + mock + IPA gia (xem signboot.py --selftest), nhung CHUA test
# tren IPA SignDev that / iPhone that. Amfid tren may that moi la
# nguoi phan xu cuoi cung — gui log lai de sua neu cai that bai.

import datetime
import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
import time
import zipfile
import zlib

try:
    from .sb_common import TARGET_BUNDLE_ID, SignBootError, log, ok, warn
except ImportError:  # chay doc lap khi test
    from sb_common import TARGET_BUNDLE_ID, SignBootError, log, ok, warn

try:
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.x509.oid import NameOID as _NameOID
    _CRYPTO_OK = True
except ImportError:  # a-Shell nao chua co cryptography thi bao ro luc ky
    _CRYPTO_OK = False

# --- Code signing (theo cs_blobs.h / siboot) ---
PAGE_SHIFT = 14
PAGE_SIZE = 1 << PAGE_SHIFT
CD_VERSION = 0x20400
_CD_HEADER_SIZE = 88  # CodeDirectory 0x20400: 9 u32 + 4 byte + 4 u32 + 4 u64
CSMAGIC_REQUIREMENT = 0xFADE0C00
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_RESOURCES = 3
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7
CSSLOT_SIGNATURE = 0x10000

MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 0x2
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x20
LC_ENCRYPTION_INFO_64 = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_LINKEDIT_DATA = 0x2C
LC_DYLD_EXPORTS_TRIE = 0x33
LC_DYLD_CHAINED_FIXUPS = 0x34
LC_DYLD_FIXUPS = 0x35

_LINKEDIT_DATA_CMDS = {LC_LINKEDIT_DATA, LC_DYLD_EXPORTS_TRIE,
                       LC_DYLD_CHAINED_FIXUPS, LC_DYLD_FIXUPS,
                       LC_SEGMENT_SPLIT_INFO, LC_DYLIB_CODE_SIGN_DRS}

# Opcode ngon ngu requirement cua Apple (theo apple-codesign):
# True=1, Identifier=2, And=6, CertificateField=11,
# CertificateGeneric=14, AnchorAppleGeneric=15. Match: 0=exists, 1=equal.
_OP_TRUE = 1
_OP_IDENTIFIER = 2
_OP_AND = 6
_OP_CERT_FIELD = 11
_OP_CERT_GENERIC = 14
_OP_ANCHOR_APPLE_GENERIC = 15
_MATCH_EXISTS = 0
_MATCH_EQUAL = 1
# OID 1.2.840.113635.100.6.2.1 (dang DER tho): policy WWDR cua cert Apple.
_WWDR_POLICY_OID = bytes((0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64,
                          0x06, 0x02, 0x01))

# Chung chi trung gian WWDR cua Apple (cong khai, tai tu
# apple.com/certificateauthority) — dung de ghep chuoi CMS.
# Leaf do portal cap luon do 1 trong cac WWDR nay ky; chon
# cai co subject == issuer cua leaf. Root Apple nam san
# trong trust store cua iOS nen khong can nhung vao CMS.
_WWDR_G2 = (
    "MIIC9zCCAnygAwIBAgIIb+/Y9emjp+4wCgYIKoZIzj0EAwIwZzEbMBkGA1UEAwwSQXBwbGUgUm9v"
    "dCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UE"
    "CgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNTA2MjM0MzI0WhcNMjkwNTA2MjM0MzI0"
    "WjCBgDE0MDIGA1UEAwwrQXBwbGUgV29ybGR3aWRlIERldmVsb3BlciBSZWxhdGlvbnMgQ0EgLSBH"
    "MjEmMCQGA1UECwwdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxEzARBgNVBAoMCkFwcGxl"
    "IEluYy4xCzAJBgNVBAYTAlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3fC3BkvP3XMEE8RD"
    "iQOTgPte9nStQmFSWAImUxnIYyIHCVJhysTZV+9tJmiLdJGMxPmAaCj8CWjwENrp0C7JGqOB9zCB"
    "9DBGBggrBgEFBQcBAQQ6MDgwNgYIKwYBBQUHMAGGKmh0dHA6Ly9vY3NwLmFwcGxlLmNvbS9vY3Nw"
    "MDQtYXBwbGVyb290Y2FnMzAdBgNVHQ4EFgQUhLaEzDqGYnIWWZToGqO9SN863wswDwYDVR0TAQH/"
    "BAUwAwEB/zAfBgNVHSMEGDAWgBS7sN6hWDOImqSKmd6+veuv2sskqzA3BgNVHR8EMDAuMCygKqAo"
    "hiZodHRwOi8vY3JsLmFwcGxlLmNvbS9hcHBsZXJvb3RjYWczLmNybDAOBgNVHQ8BAf8EBAMCAQYw"
    "EAYKKoZIhvdjZAYCDwQCBQAwCgYIKoZIzj0EAwIDaQAwZgIxANmxxzHGI/ZPTdDZR8V9GGkRh3En"
    "02it4Jtlmr5s3z9GppAJvm6hOyywUYlBPIfSvwIxAPxkUolLPF2/axzCiZgvcq61m6oaCyNUd1To"
    "FUOixRLal1BzfF7QbrJcYlDXUfE6Wg=="
)
_WWDR_G3 = (
    "MIIEUTCCAzmgAwIBAgIQfK9pCiW3Of57m0R6wXjF7jANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQG"
    "EwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBB"
    "dXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMjAwMjE5MTgxMzQ3WhcNMzAwMjIw"
    "MDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBD"
    "ZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzMxEzARBgNVBAoMCkFwcGxlIEluYy4x"
    "CzAJBgNVBAYTAlVTMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2PWJ/KhZC4fHTJEu"
    "LVaQ03gdpDDppUjvC0O/LYT7JF1FG+XrWTYSXFRknmxiLbTGl8rMPPbWBpH85QKmHGq0edVny6zp"
    "PwcR4YS8Rx1mjjmi6LRJ7TrS4RBgeo6TjMrA2gzAg9Dj+ZHWp4zIwXPirkbRYp2SqJBgN31ols2N"
    "4Pyb+ni743uvLRfdW/6AWSN1F7gSwe0b5TTO/iK1nkmw5VW/j4SiPKi6xYaVFuQAyZ8D0MyzOhZ7"
    "1gVcnetHrg21LYwOaU1A0EtMOwSejSGxrC5DVDDOwYqGlJhL32oNP/77HK6XF8J4CjDgXx9UO0m3"
    "JQAaN4LSVpelUkl8YDib7wIDAQABo4HvMIHsMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgw"
    "FoAUK9BpR5R2Cf70a40uQKb3R01/CF4wRAYIKwYBBQUHAQEEODA2MDQGCCsGAQUFBzABhihodHRw"
    "Oi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhMC4GA1UdHwQnMCUwI6AhoB+GHWh0"
    "dHA6Ly9jcmwuYXBwbGUuY29tL3Jvb3QuY3JsMB0GA1UdDgQWBBQJ/sAVkPmvZAqSErkmKGMMl+yn"
    "sjAOBgNVHQ8BAf8EBAMCAQYwEAYKKoZIhvdjZAYCAQQCBQAwDQYJKoZIhvcNAQELBQADggEBAK1l"
    "E+j24IF3RAJHQr5fpTkg6mKp/cWQyXMT1Z6b0KoPjY3L7QHPbChAW8dVJEH4/M/BtSPp3Ozxb8qA"
    "HXfCxGFJJWevD8o5Ja3T43rMMygNDi6hV0Bz+uZcrgZRKe3jhQxPYdwyFot30ETKXXIDMUacrptA"
    "Gvr04NM++i+MZp+XxFRZ79JI9AeZSWBZGcfdlNHAwWx/eCHvDOs7bJmCS1JgOLU5gm3sUjFTvg+R"
    "TElJdI+mUcuER04ddSduvfnSXPN/wmwLCTbiZOTCNwMUGdXqapSqqdv+9poIZ4vvK7iqF0mDr8/L"
    "vOnP6pVxsLRFoszlh6oKw0E6eVzaUDSdlTs="
)
_WWDR_G4 = (
    "MIIEVTCCAz2gAwIBAgIUE9x3lVJx5T3GMujM/+Uh88zFztIwDQYJKoZIhvcNAQELBQAwYjELMAkG"
    "A1UEBhMCVVMxEzARBgNVBAoTCkFwcGxlIEluYy4xJjAkBgNVBAsTHUFwcGxlIENlcnRpZmljYXRp"
    "b24gQXV0aG9yaXR5MRYwFAYDVQQDEw1BcHBsZSBSb290IENBMB4XDTIwMTIxNjE5MzYwNFoXDTMw"
    "MTIxMDAwMDAwMFowdTFEMEIGA1UEAww7QXBwbGUgV29ybGR3aWRlIERldmVsb3BlciBSZWxhdGlv"
    "bnMgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxCzAJBgNVBAsMAkc0MRMwEQYDVQQKDApBcHBsZSBJ"
    "bmMuMQswCQYDVQQGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANAfeKp6JzKw"
    "Rl/nF3bYoJ0OKY6tPTKlxGs3yeRBkWq3eXFdDDQEYHX3rkOPR8SGHgjov9Y5Ui8eZ/xx8YJtPH4G"
    "UnadLLzVQ+mxtLxAOnhRXVGhJeG+bJGdayFZGEHVD41tQSo5SiHgkJ9OE0/QjJoyuNdqkh4laqQy"
    "ziIZhQVg3AJK8lrrd3kCfcCXVGySjnYB5kaP5eYq+6KwrRitbTOFOCOL6oqW7Z+uZk+jDEAnbZXQ"
    "YojZQykn/e2kv1MukBVlPNkuYmQzHWxq3Y4hqqRfFcYw7V/mjDaSlLfcOQIA+2SM1AyB8j/VNJeH"
    "dSbCb64DYyEMe9QbsWLFApy9/a8CAwEAAaOB7zCB7DASBgNVHRMBAf8ECDAGAQH/AgEAMB8GA1Ud"
    "IwQYMBaAFCvQaUeUdgn+9GuNLkCm90dNfwheMEQGCCsGAQUFBwEBBDgwNjA0BggrBgEFBQcwAYYo"
    "aHR0cDovL29jc3AuYXBwbGUuY29tL29jc3AwMy1hcHBsZXJvb3RjYTAuBgNVHR8EJzAlMCOgIaAf"
    "hh1odHRwOi8vY3JsLmFwcGxlLmNvbS9yb290LmNybDAdBgNVHQ4EFgQUW9n6HeeaGgujmXYiUIY+"
    "kchbd6gwDgYDVR0PAQH/BAQDAgEGMBAGCiqGSIb3Y2QGAgEEAgUAMA0GCSqGSIb3DQEBCwUAA4IB"
    "AQA/Vj2e5bbDeeZFIGi9v3OLLBKeAuOugCKMBB7DUshwgKj7zqew1UJEggOCTwb8O0kU+9h0UoWv"
    "p50h5wESA5/NQFjQAde/MoMrU1goPO6cn1R2PWQnxn6NHThNLa6B5rmluJyJlPefx4elUWY0Gzlx"
    "OSTjh2fvpbFoe4zuPfeutnvi0v/fYcZqdUmVIkSoBPyUuAsuORFJEtHlgepZAE9bPFo22noicwkJ"
    "ac3AfOriJP6YRLj477JxPxpd1F1+M02cHSS+APCQA1iZQT0xWmJArzmoUUOSqwSonMJNsUvSq3xK"
    "X+udO7xPiEAGE/+QF4oIRynoYpgppU8RBWk6z/Kf"
)
_WWDR_G5 = (
    "MIIEVTCCAz2gAwIBAgIUO36ACu7TAqHm7NuX2cqsKJzxaZQwDQYJKoZIhvcNAQELBQAwYjELMAkG"
    "A1UEBhMCVVMxEzARBgNVBAoTCkFwcGxlIEluYy4xJjAkBgNVBAsTHUFwcGxlIENlcnRpZmljYXRp"
    "b24gQXV0aG9yaXR5MRYwFAYDVQQDEw1BcHBsZSBSb290IENBMB4XDTIwMTIxNjE5Mzg1NloXDTMw"
    "MTIxMDAwMDAwMFowdTFEMEIGA1UEAww7QXBwbGUgV29ybGR3aWRlIERldmVsb3BlciBSZWxhdGlv"
    "bnMgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxCzAJBgNVBAsMAkc1MRMwEQYDVQQKDApBcHBsZSBJ"
    "bmMuMQswCQYDVQQGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ9d2h/7+rzQ"
    "SyI8x9Ym+hf39J8ePmQRZprvXr6rNL2qLCFu1h6UIYUsdMEOEGGqPGNKfkrjyHXWz8KcCEh7arkp"
    "sclm/ciKFtGyBDyCuoBs4v8Kcuus/jtvSL6eixFNlX2ye5AvAhxO/Em+12+1T754xtress3J2WYR"
    "O1rpCUVziVDUTuJoBX7adZxLAa7a489tdE3eU9DVGjiCOtCd410pe7GB6iknC/tgfIYS+/BiTwbn"
    "TNEf2W2e7XPaeCENnXDZRleQX2eEwXN3CqhiYraucIa7dSOJrXn25qTU/YMmMgo7JJJbIKGc0S+A"
    "GJvdPAvntf3sgFcPF54/K4cnu/cCAwEAAaOB7zCB7DASBgNVHRMBAf8ECDAGAQH/AgEAMB8GA1Ud"
    "IwQYMBaAFCvQaUeUdgn+9GuNLkCm90dNfwheMEQGCCsGAQUFBwEBBDgwNjA0BggrBgEFBQcwAYYo"
    "aHR0cDovL29jc3AuYXBwbGUuY29tL29jc3AwMy1hcHBsZXJvb3RjYTAuBgNVHR8EJzAlMCOgIaAf"
    "hh1odHRwOi8vY3JsLmFwcGxlLmNvbS9yb290LmNybDAdBgNVHQ4EFgQUGYuXjUpbYXhX9KVcNRKK"
    "OQjjsHUwDgYDVR0PAQH/BAQDAgEGMBAGCiqGSIb3Y2QGAgEEAgUAMA0GCSqGSIb3DQEBCwUAA4IB"
    "AQBaxDWi2eYKnlKiAIIid81yL5D5Iq8UJcyqCkJgksK9dR3rTMoV5X5rQBBe+1tFdA3wen2Ikc7e"
    "Y4tCidIY30GzWJ4GCIdI3UCvI9Xt6yxg5eukfxzpnIPWlF9MYjmKTq4TjX1DuNxerL4YQPLmDyxd"
    "E5Pxe2WowmhI3v+0lpsM+zI2np4NlV84CouW0hJst4sLjtc+7G8Bqs5NRWDbhHFmYuUZZTDNiv9F"
    "U/tu+4h3Q8NIY/n3UbNyXnniVs+8u4S5OFp4rhFIUrsNNYuU3sx0mmj1SWCUrPKosxWGkNDMMEOG"
    "0+VwAlG0gcCol9Tq6rCMCUDvOJOyzSID62dDZchF"
)
_WWDR_G6 = (
    "MIIDFjCCApygAwIBAgIUIsGhRwp0c2nvU4YSycafPTjzbNcwCgYIKoZIzj0EAwMwZzEbMBkGA1UE"
    "AwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhv"
    "cml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMjEwMzE3MjAzNzEwWhcN"
    "MzYwMzE5MDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0"
    "aW9ucyBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzYxEzARBgNVBAoMCkFwcGxl"
    "IEluYy4xCzAJBgNVBAYTAlVTMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEbsQKC94PrlWmZXnXgtxz"
    "dVJL8T0SGYngDRGpngn3N6PT8JMEb7FDi4bBmPhCnZ3/sq6PF/cGcKXWsL5vOteRhyJ45x3ASP7c"
    "OB+aao90fcpxSv/EZFbniAbNgZGhIhpIo4H6MIH3MBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0j"
    "BBgwFoAUu7DeoVgziJqkipnevr3rr9rLJKswRgYIKwYBBQUHAQEEOjA4MDYGCCsGAQUFBzABhipo"
    "dHRwOi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhZzMwNwYDVR0fBDAwLjAsoCqg"
    "KIYmaHR0cDovL2NybC5hcHBsZS5jb20vYXBwbGVyb290Y2FnMy5jcmwwHQYDVR0OBBYEFD8vlCNR"
    "01DJmig97bB85c+lkGKZMA4GA1UdDwEB/wQEAwIBBjAQBgoqhkiG92NkBgIBBAIFADAKBggqhkjO"
    "PQQDAwNoADBlAjBAXhSq5IyKogMCPtw490BaB677CaEGJXufQB/EqZGd6CSjiCtOnuMTbXVXmxxc"
    "xfkCMQDTSPxarZXvNrkxU3TkUMI33yzvFVVRT4wxWJC994OsdcZ4+RGNsYDyR5gmdr0nDGg="
)

def _need_crypto():
    if not _CRYPTO_OK:
        raise SignBootError(
            "Can thu vien cryptography de ky (a-Shell: cai cryptography "
            "truoc khi ky).")


def _sha256(data):
    return hashlib.sha256(data).digest()


def _align_up(n, a):
    return (n + a - 1) // a * a


def _blob(magic, payload):
    """1 blob: magic + length + payload."""
    return struct.pack(">II", magic, len(payload) + 8) + payload


def _plist_xml(value):
    """Plist XML, key sap xep (nhu codesign viet plist)."""
    return plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=True)


# ---------------------------------------------------------------- DER toi thieu

def _der_len(n):
    if n < 0x80:
        return bytes((n,))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(raw),)) + raw


def _der_tlv(tag, content):
    content = bytes(content)
    return bytes((tag,)) + _der_len(len(content)) + content


def _der_seq(*parts):
    return _der_tlv(0x30, b"".join(parts))


def _der_set(*parts):
    return _der_tlv(0x31, b"".join(parts))


def _der_int(n):
    if n < 0:
        raise SignBootError("So am khong ma hoa DER duoc: %d" % n)
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray((parts[0] * 40 + parts[1],))
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return _der_tlv(0x06, body)


def _der_null():
    return b"\x05\x00"


def _der_octets(data):
    return _der_tlv(0x04, data)


def _der_utf8(text):
    return _der_tlv(0x0C, text.encode("utf-8"))


def _der_utc(unix):
    return _der_tlv(0x17, time.strftime("%y%m%d%H%M%SZ",
                                        time.gmtime(unix)).encode("ascii"))


def _der_ctx(n, content):
    """[n] EXPLICIT / constructed (dung cho [0] trong CMS)."""
    return _der_tlv(0xA0 | n, content)


# ---------------------------------------------------------------- Identity ky

class _Identity:
    """Thu ky: leaf DER, chuoi WWDR, khoa, CN, issuer/serial (dang DER)."""

    def __init__(self, leaf_der, chain, key, cn, issuer_der, serial, team):
        self.leaf_der = leaf_der
        self.chain = chain
        self.key = key
        self.cn = cn
        self.issuer_der = issuer_der
        self.serial = serial
        self.team = team


def _pick_chain(leaf_cert):
    """Tim WWDR trung gian co subject == issuer cua leaf. Khong thay
    thi chi ky bang leaf (CMS van hop le, openssl verify duoc) va
    canh bao ro — tren may that amfid co the tu choi vi thieu chuoi."""
    want = leaf_cert.issuer.public_bytes()
    for name in ("_WWDR_G2", "_WWDR_G3", "_WWDR_G4", "_WWDR_G5", "_WWDR_G6"):
        import base64 as _b64
        der = _b64.b64decode(globals()[name])
        try:
            cand = _x509.load_der_x509_certificate(der)
        except Exception:
            continue
        if cand.subject.public_bytes() == want:
            return [der]
    warn("Khong tim thay chung chi trung gian WWDR cho issuer cua leaf "
         "— CMS chi chua leaf, amfid co the tu choi tren may that")
    return []


def _load_identity(cert_pem, key_pem, team_id):
    """Doc cert/key PEM -> _Identity (can cryptography)."""
    _need_crypto()
    with open(cert_pem, "rb") as f:
        cert = _x509.load_pem_x509_certificate(f.read())
    with open(key_pem, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None)
    cn_attrs = cert.subject.get_attributes_for_oid(_NameOID.COMMON_NAME)
    if not cn_attrs:
        raise SignBootError("Chung chi ky khong co CN")
    return _Identity(
        cert.public_bytes(serialization.Encoding.DER),
        _pick_chain(cert), key, cn_attrs[0].value,
        cert.issuer.public_bytes(), cert.serial_number, team_id)


# ---------------------------------------------------------------- Provision

def _provision_plist(prov_data):
    """Plist XML trong file .mobileprovision (CMS) -> dict."""
    start = prov_data.find(b"<?xml")
    end = prov_data.find(b"</plist>")
    if start < 0 or end < 0:
        raise SignBootError("Khong doc duoc plist trong .mobileprovision")
    return plistlib.loads(prov_data[start:end + len(b"</plist>")])


def _parse_provision_entitlements(prov_data):
    return _provision_plist(prov_data).get("Entitlements") or {}


def _provision_team_id(prov_data):
    plist = _provision_plist(prov_data)
    teams = plist.get("TeamIdentifier") or []
    if teams:
        return str(teams[0])
    return str(plist.get("TeamName") or "")


# ---------------------------------------------------------------- Requirements

def _req_data(raw):
    """Du lieu trong requirement: u32 do dai + bytes + dem 0 toi boi 4."""
    out = struct.pack(">I", len(raw)) + raw
    return out + b"\x00" * (-len(out) % 4)


def _build_requirements(identifier, common_name):
    """Designated requirement that:
    identifier "X" and anchor apple generic and certificate
    leaf[subject.CN] = "CN" and certificate 1[field.1.2.840.113635.
    100.6.2.1] exists — dang nhi phan giong codesign viet (mo dau
    bang True, roi chuoi And long nhau)."""
    expr = b"".join([
        struct.pack(">I", _OP_TRUE),
        struct.pack(">II", _OP_AND, _OP_IDENTIFIER),
        _req_data(identifier.encode("utf-8")),
        struct.pack(">II", _OP_AND, _OP_ANCHOR_APPLE_GENERIC),
        struct.pack(">III", _OP_AND, _OP_CERT_FIELD, 0),
        _req_data(b"subject.CN"),
        struct.pack(">I", _MATCH_EQUAL),
        _req_data(common_name.encode("utf-8")),
        struct.pack(">II", _OP_CERT_GENERIC, 1),
        _req_data(_WWDR_POLICY_OID),
        struct.pack(">I", _MATCH_EXISTS),
    ])
    inner = _blob(CSMAGIC_REQUIREMENT, expr)
    # Requirements: magic, length, count=1, type=3 (designated), offset=20.
    return struct.pack(">IIIII", CSMAGIC_REQUIREMENTS, 20 + len(inner),
                       1, 3, 20) + inner


# ---------------------------------------------------------------- Entitlements DER

def _der_value(v, key="?"):
    """1 gia tri entitlements sang DER (theo dinh dang DER
    entitlements cua Apple: dict=0xB0, entry=SEQUENCE(key, value))."""
    if isinstance(v, bool):
        return _der_tlv(0x01, b"\xff" if v else b"\x00")
    if isinstance(v, str):
        return _der_utf8(v)
    if isinstance(v, int):
        return _der_int(v)
    if isinstance(v, (bytes, bytearray)):
        return _der_tlv(0x04, bytes(v))
    if isinstance(v, list):
        return _der_tlv(0x30, b"".join(_der_value(i, key) for i in v))
    if isinstance(v, dict):
        return _der_tlv(0xB0, _der_entries(v))
    raise SignBootError("Entitlement '%s': kieu %s khong ma hoa DER "
                        "duoc" % (key, type(v).__name__))


def _der_entries(d):
    return b"".join(_der_seq(_der_utf8(k), _der_value(d[k], k))
                    for k in sorted(d))


def _der_entitlements(ent):
    """DER entitlements: tag 0x70, version 1, dict 0xB0."""
    return _der_tlv(0x70, _der_int(1) + _der_tlv(0xB0, _der_entries(ent)))


def _ent_blobs(entitlements):
    """(blob slot 5, blob slot 7) neu co entitlements, khong thi (None, None).
    Slot 5 hash TOAN BO blob (gom ca header 8 byte), khong phai chi plist."""
    if entitlements is None:
        return None, None
    xml = _blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, _plist_xml(entitlements))
    der = _blob(CSMAGIC_DER_ENTITLEMENTS, _der_entitlements(entitlements))
    return xml, der

# ---------------------------------------------------------------- CodeDirectory

def _special_hashes(requirements, entitlements, info_plist_data,
                    code_resources_data):
    """Hash cac slot dac biet: 1=Info, 2=Requirements, 3=CodeResources,
    5=entitlements XML (ca blob), 7=entitlements DER (ca blob)."""
    sp = {CSSLOT_REQUIREMENTS: _sha256(requirements)}
    if info_plist_data:
        sp[CSSLOT_INFOSLOT] = _sha256(info_plist_data)
    if code_resources_data:
        sp[CSSLOT_RESOURCES] = _sha256(code_resources_data)
    if entitlements is not None:
        ent_blob, der_blob = _ent_blobs(entitlements)
        sp[CSSLOT_ENTITLEMENTS] = _sha256(ent_blob)
        sp[CSSLOT_DER_ENTITLEMENTS] = _sha256(der_blob)
    return sp


def _build_code_directory(identifier, team_id, code_limit, page_hashes,
                          specials, exec_flags, exec_base, exec_limit):
    """CodeDirectory 0x20400, header 88 byte. hashOffset CHI VE slot 0
    (hash code dau tien); slot dac biet n nam o hashOffset - n*32.
    flags cua CodeDirectory = 0; exec_flags (1 = main binary, 0x100 /
    0x200 = cdhash AMFI) nam o execSegFlags (u64 cuoi header)."""
    n_special = max(specials) if specials else 0
    n_code = len(page_hashes)
    ident = identifier.encode("utf-8") + b"\x00"
    team = team_id.encode("utf-8") + b"\x00" if team_id else b""
    ident_off = _CD_HEADER_SIZE
    team_off = _CD_HEADER_SIZE + len(ident) if team else 0
    hash_off = _CD_HEADER_SIZE + len(ident) + len(team) + n_special * 32
    length = hash_off + n_code * 32
    header = struct.pack(
        ">9I", CSMAGIC_CODEDIRECTORY, length, CD_VERSION, 0,
        hash_off, ident_off, n_special, n_code, code_limit)
    header += bytes((32, 2, 0, PAGE_SHIFT))
    header += struct.pack(">4I", 0, 0, team_off, 0)
    header += struct.pack(">4Q", 0, exec_base, exec_limit, exec_flags)
    assert len(header) == _CD_HEADER_SIZE, "header CodeDirectory sai"
    out = bytearray(header) + ident + team
    for slot in range(n_special, 0, -1):
        out += specials.get(slot, b"\x00" * 32)
    for h in page_hashes:
        out += h
    assert len(out) == length, "CodeDirectory length sai: %d != %d" % (
        len(out), length)
    return bytes(out)


# ---------------------------------------------------------------- CMS tu viet tay

def _cms_attribute(oid, *values):
    return _der_seq(_der_oid(oid), _der_set(*values))


def _build_cms(codedir, identity, sign=True):
    """CMS SignedData TACH RIENG (detached, eContent ABSENT) tren
    CodeDirectory. Tu viet tay vi `openssl cms -sign` khong them
    duoc thuoc tinh cdhash 1.2.840.113635.100.9.1/.2 cua Apple.
    sign=False: cung cau truc voi chu ky 0 (de do kich thuoc — chu ky
    RSA dai co dinh theo khoa, UTCTime rong co dinh, nen kich thuoc
    khong doi khi ky that)."""
    digest = _sha256(codedir)
    cdhashes = _plist_xml({"cdhashes": [digest[:20]]})
    attrs = sorted([
        _cms_attribute("1.2.840.113549.1.9.3",
                       _der_oid("1.2.840.113549.1.7.1")),
        _cms_attribute("1.2.840.113549.1.9.5",
                       _der_utc(int(time.time()))),
        _cms_attribute("1.2.840.113549.1.9.4", _der_octets(digest)),
        _cms_attribute("1.2.840.113635.100.9.2",
                       _der_seq(_der_oid("2.16.840.1.101.3.4.2.1"),
                                _der_octets(digest))),
        _cms_attribute("1.2.840.113635.100.9.1", _der_octets(cdhashes)),
    ])
    signed_attrs = _der_set(*attrs)
    if sign:
        sig = identity.key.sign(signed_attrs, padding.PKCS1v15(),
                                hashes.SHA256())
    else:
        sig = b"\x00" * ((identity.key.key_size + 7) // 8)
    signer = _der_seq(
        _der_int(1),
        _der_seq(identity.issuer_der, _der_int(identity.serial)),
        _der_seq(_der_oid("2.16.840.1.101.3.4.2.1"), _der_null()),
        _der_ctx(0, b"".join(attrs)),
        _der_seq(_der_oid("1.2.840.113549.1.1.1"), _der_null()),
        _der_octets(sig))
    certs = sorted([identity.leaf_der] + list(identity.chain))
    signed_data = _der_seq(
        _der_int(1),
        _der_set(_der_seq(_der_oid("2.16.840.1.101.3.4.2.1"),
                          _der_null())),
        _der_seq(_der_oid("1.2.840.113549.1.7.1")),
        _der_ctx(0, b"".join(certs)),
        _der_set(signer))
    return _der_seq(_der_oid("1.2.840.113549.1.7.2"),
                    _der_ctx(0, signed_data))


def _build_superblob(blobs):
    """SuperBlob: header + index + cac blob noi nhau (khong can 8
    byte rieng), tong do dai dem 0 toi boi 16."""
    blobs = sorted(blobs, key=lambda b: b[0])
    index_size = 12 + 8 * len(blobs)
    index, body = b"", b""
    for slot, payload in blobs:
        index += struct.pack(">II", slot, index_size + len(body))
        body += payload
    out = (struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE,
                       index_size + len(body), len(blobs))
           + index + body)
    return out + b"\x00" * (-len(out) % 16)


# ---------------------------------------------------------------- Mach-O parse

def _parse_header(data):
    """Tra (is_64, ncmds, sizeofcmds). Chi ho tro Mach-O 64-bit little-endian."""
    if len(data) < 32:
        raise SignBootError("File Mach-O qua ngan (%d byte)" % len(data))
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic != MH_MAGIC_64:
        raise SignBootError("Khong phai Mach-O 64-bit (magic 0x%08x)" % magic)
    _cputype, _sub, _ftype, ncmds, sizeofcmds = struct.unpack_from("<IIIII", data, 4)
    return True, ncmds, sizeofcmds


def _walk_commands(data):
    """Tra list dict {cmd, cmdsize, offset} cho cac load command."""
    _is64, ncmds, _sizeof = _parse_header(data)
    cmds = []
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            raise SignBootError("Load command vuot qua dau file")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise SignBootError("Load command hong (cmd=0x%x size=%d)" % (cmd, cmdsize))
        cmds.append({"cmd": cmd, "cmdsize": cmdsize, "offset": off})
        off += cmdsize
    return cmds


def _find_cmd(cmds, cmd):
    for c in cmds:
        if c["cmd"] == cmd:
            return c
    return None


def _filetype(data):
    return struct.unpack_from("<I", data, 12)[0]


def _segment_64(data, cmds, want_name):
    """(fileoff, filesize, vmsize, cmd_offset) cua segment 64-bit."""
    for c in cmds:
        if c["cmd"] != LC_SEGMENT_64:
            continue
        name = bytes(data[c["offset"] + 8:c["offset"] + 24]).split(b"\x00")[0]
        if name != want_name:
            continue
        vmsize, fileoff, filesize = struct.unpack_from(
            "<QQQ", data, c["offset"] + 32)
        return fileoff, filesize, vmsize, c["offset"]
    return None


def _macho_uuid(data):
    """UUID cua Mach-O (LC_UUID), hoac None."""
    try:
        cmds = _walk_commands(data)
    except SignBootError:
        return None
    for c in cmds:
        if c["cmd"] == LC_UUID and c["cmdsize"] >= 24:
            return bytes(data[c["offset"] + 8:c["offset"] + 24]).hex()
    return None


def _referenced_offsets(data, cmds):
    """Cac file offset ma load command tro toi (>= 32+sizeofcmds)."""
    offs = []
    for c in cmds:
        o = c["offset"]
        cmd = c["cmd"]
        if cmd == LC_SEGMENT_64:
            fileoff, filesize = struct.unpack_from("<QQ", data, o + 40)
            if fileoff:
                offs.append(fileoff)
            nsects = struct.unpack_from("<I", data, o + 64)[0]
            for i in range(nsects):
                so = o + 72 + i * 80
                sec_off = struct.unpack_from("<Q", data, so + 48)[0]
                if sec_off:
                    offs.append(sec_off)
        elif cmd == LC_SEGMENT:
            fileoff, filesize = struct.unpack_from("<II", data, o + 36)
            if fileoff:
                offs.append(fileoff)
            nsects = struct.unpack_from("<I", data, o + 60)[0]
            for i in range(nsects):
                so = o + 56 + i * 68
                sec_off = struct.unpack_from("<I", data, so + 40)[0]
                if sec_off:
                    offs.append(sec_off)
        elif cmd == LC_SYMTAB:
            symoff = struct.unpack_from("<I", data, o + 8)[0]
            stroff = struct.unpack_from("<I", data, o + 16)[0]
            if symoff:
                offs.append(symoff)
            if stroff:
                offs.append(stroff)
        elif cmd == LC_DYSYMTAB:
            for idx in (6, 8, 10, 12, 14, 16):
                v = struct.unpack_from("<I", data, o + 8 + idx * 4)[0]
                if v:
                    offs.append(v)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            for f in (8, 16, 24, 32, 40):
                v = struct.unpack_from("<I", data, o + f)[0]
                if v:
                    offs.append(v)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64,
                     LC_CODE_SIGNATURE, LC_FUNCTION_STARTS, LC_DATA_IN_CODE):
            v = struct.unpack_from("<I", data, o + 8)[0]
            if v:
                offs.append(v)
        elif cmd in _LINKEDIT_DATA_CMDS:
            v = struct.unpack_from("<I", data, o + 8)[0]
            if v:
                offs.append(v)
    return offs


def _adjust_offsets(buf, cmds, insert_pos, delta):
    """Doi tat ca file offset >= insert_pos them delta (khi chen 16 byte
    vao giua header va du lieu). buf la bytearray, cmds la list cu."""
    def _adj(off, size=4):
        if size == 4:
            v = struct.unpack_from("<I", buf, off)[0]
            if v >= insert_pos:
                struct.pack_into("<I", buf, off, v + delta)
        else:
            v = struct.unpack_from("<Q", buf, off)[0]
            if v >= insert_pos:
                struct.pack_into("<Q", buf, off, v + delta)

    for c in cmds:
        o = c["offset"]
        cmd = c["cmd"]
        if cmd == LC_SEGMENT_64:
            fileoff = struct.unpack_from("<Q", buf, o + 40)[0]
            filesize = struct.unpack_from("<Q", buf, o + 48)[0]
            if fileoff >= insert_pos:
                struct.pack_into("<Q", buf, o + 40, fileoff + delta)
            elif fileoff < insert_pos < fileoff + filesize:
                struct.pack_into("<Q", buf, o + 48, filesize + delta)
            nsects = struct.unpack_from("<I", buf, o + 64)[0]
            for i in range(nsects):
                _adj(o + 72 + i * 80 + 48, 8)
        elif cmd == LC_SEGMENT:
            fileoff = struct.unpack_from("<I", buf, o + 36)[0]
            filesize = struct.unpack_from("<I", buf, o + 40)[0]
            if fileoff >= insert_pos:
                struct.pack_into("<I", buf, o + 36, fileoff + delta)
            elif fileoff < insert_pos < fileoff + filesize:
                struct.pack_into("<I", buf, o + 40, filesize + delta)
            nsects = struct.unpack_from("<I", buf, o + 60)[0]
            for i in range(nsects):
                _adj(o + 56 + i * 68 + 40, 4)
        elif cmd == LC_SYMTAB:
            _adj(o + 8)
            _adj(o + 16)
        elif cmd == LC_DYSYMTAB:
            for idx in (6, 8, 10, 12, 14, 16):
                _adj(o + 8 + idx * 4)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            for f in (8, 16, 24, 32, 40):
                _adj(o + f)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64,
                     LC_CODE_SIGNATURE, LC_FUNCTION_STARTS, LC_DATA_IN_CODE):
            _adj(o + 8)
        elif cmd in _LINKEDIT_DATA_CMDS:
            _adj(o + 8)


def _insert_code_signature_cmd(data):
    """Chen lenh LC_CODE_SIGNATURE (16 byte) vao cuoi load commands.
    Tra (data_moi, cmd_offset). Dung khoang trong neu du, khong thi
    dich toan bo du lieu sau header sang phai 16 byte + sua offset."""
    _is64, ncmds, sizeofcmds = _parse_header(data)
    cmds = _walk_commands(data)
    pos = 32 + sizeofcmds
    refs = [o for o in _referenced_offsets(data, cmds) if o >= pos]
    first_data = min(refs) if refs else len(data)
    slack = first_data - pos
    if slack >= 16:
        buf = bytearray(data)
        # Header Mach-O 64: magic(0) cputype(4) subtype(8) filetype(12)
        # ncmds(16) sizeofcmds(20) flags(24) reserved(28)
        struct.pack_into("<I", buf, 16, ncmds + 1)
        struct.pack_into("<I", buf, 20, sizeofcmds + 16)
        struct.pack_into("<II", buf, pos, LC_CODE_SIGNATURE, 16)
        struct.pack_into("<II", buf, pos + 8, 0, 0)  # dataoff/datasize: dien sau
        return bytes(buf), pos
    # Khong du cho trong: dich du lieu
    buf = bytearray(data[:pos]) + bytearray(16) + bytearray(data[pos:])
    _adjust_offsets(buf, cmds, pos, 16)
    struct.pack_into("<I", buf, 16, ncmds + 1)
    struct.pack_into("<I", buf, 20, sizeofcmds + 16)
    struct.pack_into("<II", buf, pos, LC_CODE_SIGNATURE, 16)
    struct.pack_into("<II", buf, pos + 8, 0, 0)
    return bytes(buf), pos


def _update_linkedit(data, new_len):
    """Cap nhat __LINKEDIT filesize/vmsize sau khi them chu ky.
    vmsize can theo trang 16 KiB (nhu codesign)."""
    buf = bytearray(data)
    cmds = _walk_commands(bytes(buf))
    seg = _segment_64(bytes(buf), cmds, b"__LINKEDIT")
    if seg is None:
        return bytes(buf)
    fileoff, _filesize, vmsize, cmd_off = seg
    new_filesize = new_len - fileoff
    struct.pack_into("<Q", buf, cmd_off + 48, new_filesize)
    if _align_up(new_filesize, PAGE_SIZE) > vmsize:
        struct.pack_into("<Q", buf, cmd_off + 32,
                         _align_up(new_filesize, PAGE_SIZE))
    return bytes(buf)


# ---------------------------------------------------------------- Ky 1 Mach-O

def _exec_flags(filetype, entitlements):
    """execSegFlags: 1 neu la main executable (MH_EXECUTE), them
    0x100/0x200 neu entitlements cho phep AMFI dung cdhash."""
    flags = 0
    if filetype == MH_EXECUTE:
        flags = 1
        if entitlements:
            if entitlements.get("com.apple.private.amfi.can-load-cdhash") is True:
                flags |= 0x100
            if entitlements.get("com.apple.private.amfi.can-execute-cdhash") is True:
                flags |= 0x200
    return flags


def sign_macho_bytes(data, identifier, team_id, entitlements,
                     info_plist_data, code_resources_data, identity):
    """Ky 1 Mach-O 64-bit (khong FAT). Tra bytes moi da ky.
    Ky 1 lan: tinh truoc kich thuoc superblob bang CMS trong (chu ky
    RSA dai co dinh, UTCTime rong co dinh) roi moi hash page + ky that."""
    cmds = _walk_commands(data)
    sig = _find_cmd(cmds, LC_CODE_SIGNATURE)
    linkedit = _segment_64(data, cmds, b"__LINKEDIT")
    if linkedit is None:
        raise SignBootError("Mach-O khong co __LINKEDIT — khong ky duoc")
    le_off, le_size, _le_vmsize, _le_cmd = linkedit
    if sig is not None:
        dataoff_old, datasize_old = struct.unpack_from(
            "<II", data, sig["offset"] + 8)
        if dataoff_old + datasize_old != len(data) or \
                le_off + le_size != len(data):
            raise SignBootError("Chu ky cu khong o cuoi file (dataoff=%d)" %
                                dataoff_old)
        data = data[:dataoff_old]
        sig_off = sig["offset"]
    else:
        if le_off + le_size != len(data):
            raise SignBootError("Mach-O co du lieu sau __LINKEDIT — "
                                "khong ky an toan duoc")
        data, sig_off = _insert_code_signature_cmd(data)
    text = _segment_64(data, _walk_commands(data), b"__TEXT")
    if text is None:
        raise SignBootError("Mach-O khong co __TEXT — khong ky duoc")
    text_off, text_size, _t_vmsize, _t_cmd = text
    # codeLimit = dataoff, can 16 byte, dem 0.
    dataoff = _align_up(len(data), 16)
    if dataoff > 0xFFFFFFFF:
        raise SignBootError("Mach-O qua lon de ky")
    data = data + b"\x00" * (dataoff - len(data))
    code_limit = dataoff
    flags = _exec_flags(_filetype(data), entitlements)
    requirements = _build_requirements(identifier, identity.cn)
    ent_blob, der_blob = _ent_blobs(entitlements)
    specials = _special_hashes(requirements, entitlements,
                               info_plist_data, code_resources_data)
    n_code = (code_limit + PAGE_SIZE - 1) // PAGE_SIZE
    zero = b"\x00" * 32
    blank_cd = _build_code_directory(identifier, team_id, code_limit,
                                     [zero] * n_code, specials, flags,
                                     text_off, text_off + text_size)
    cms_len = len(_build_cms(blank_cd, identity, sign=False))
    parts = [(0, len(blank_cd)), (CSSLOT_REQUIREMENTS, len(requirements))]
    if ent_blob is not None:
        parts.append((CSSLOT_ENTITLEMENTS, len(ent_blob)))
        parts.append((CSSLOT_DER_ENTITLEMENTS, len(der_blob)))
    parts.append((CSSLOT_SIGNATURE, 8 + cms_len))
    sb_size = _align_up(12 + 8 * len(parts) + sum(l for _t, l in parts), 16)
    # Patch header truoc khi hash page 0 (page 0 chua LC_CODE_SIGNATURE
    # va __LINKEDIT filesize).
    buf = bytearray(data)
    struct.pack_into("<II", buf, sig_off + 8, code_limit, sb_size)
    data = _update_linkedit(bytes(buf), code_limit + sb_size)
    pages = []
    for i in range(n_code):
        end = min((i + 1) * PAGE_SIZE, code_limit)
        pages.append(_sha256(data[i * PAGE_SIZE:end]))
    codedir = _build_code_directory(identifier, team_id, code_limit, pages,
                                    specials, flags, text_off,
                                    text_off + text_size)
    assert len(codedir) == len(blank_cd), "CodeDirectory doi dai"
    cms = _build_cms(codedir, identity, sign=True)
    assert len(cms) == cms_len, "CMS doi kich thuoc"
    blobs = [(0, codedir), (CSSLOT_REQUIREMENTS, requirements)]
    if ent_blob is not None:
        blobs.append((CSSLOT_ENTITLEMENTS, ent_blob))
        blobs.append((CSSLOT_DER_ENTITLEMENTS, der_blob))
    blobs.append((CSSLOT_SIGNATURE, _blob(CSMAGIC_BLOBWRAPPER, cms)))
    superblob = _build_superblob(blobs)
    assert len(superblob) == sb_size, \
        "Superblob ra %d byte, du tinh %d" % (len(superblob), sb_size)
    return data + superblob


def _parse_fat(data):
    """Tra list arch {cputype, subtype, offset, size, align} neu la FAT.
    FAT_MAGIC (0xCAFEBABE): cac truong big-endian. FAT_CIGAM
    (0xBEBAFECA): FAT little-endian, cac truong little-endian."""
    if len(data) < 8:
        return None
    (magic,) = struct.unpack_from(">I", data, 0)
    if magic == FAT_MAGIC:
        endian = ">"
    elif magic == FAT_CIGAM:
        endian = "<"
    else:
        return None
    (narch,) = struct.unpack_from(endian + "I", data, 4)
    archs = []
    for i in range(narch):
        o = 8 + i * 20
        ct, st, off, size, al = struct.unpack_from(endian + "IIIII", data, o)
        archs.append({"cputype": ct, "subtype": st, "offset": off,
                      "size": size, "align": al, "entry_off": o,
                      "endian": endian})
    return archs


def is_fat(data):
    return _parse_fat(data) is not None


def sign_fat_bytes(data, identifier, team_id, entitlements,
                   info_plist_data, code_resources_data, identity):
    """Ky tung slice cua FAT, rap lai FAT moi (offset can theo align,
    giu nguyen dang FAT goc: BE hay LE)."""
    archs = _parse_fat(data)
    n = len(archs)
    endian = archs[0]["endian"]
    signed = []
    for a in archs:
        sl = data[a["offset"]:a["offset"] + a["size"]]
        signed.append(sign_macho_bytes(sl, identifier, team_id,
                                       entitlements, info_plist_data,
                                       code_resources_data, identity))
    header_len = 8 + 20 * n
    out = bytearray()
    magic = FAT_MAGIC if endian == ">" else FAT_CIGAM
    out += struct.pack(endian + "II", magic, n)
    out += b"\x00" * (20 * n)
    for a, sl in zip(archs, signed):
        al = 1 << max(a["align"], 4)
        pos = _align_up(len(out), al)
        out += b"\x00" * (pos - len(out))
        off = len(out)
        out += sl
        struct.pack_into(endian + "IIIII", out, a["entry_off"],
                         a["cputype"], a["subtype"], off, len(sl),
                         a["align"])
    assert len(out) >= header_len
    return bytes(out)


def sign_macho_file(path, identifier, team_id, entitlements,
                    info_plist_data, code_resources_data, identity):
    """Ky 1 file Mach-O (64-bit hoac FAT), ghi de len file."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == FAT_MAGIC_64:
        raise SignBootError("FAT 64-bit khong ho tro: %s" % path)
    if is_fat(data):
        new = sign_fat_bytes(data, identifier, team_id, entitlements,
                             info_plist_data, code_resources_data, identity)
    else:
        new = sign_macho_bytes(data, identifier, team_id, entitlements,
                               info_plist_data, code_resources_data,
                               identity)
    with open(path, "wb") as f:
        f.write(new)
    return new

# ---------------------------------------------------------------- Tu kiem tra

def _parse_superblob(data, sig_off):
    """Doc superblob o LC_CODE_SIGNATURE. Tra dict {slot: blob (gom header)}."""
    dataoff, datasize = struct.unpack_from("<II", data, sig_off + 8)
    blob = data[dataoff:dataoff + datasize]
    if len(blob) < 12:
        raise SignBootError("Superblob qua ngan")
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise SignBootError("Superblob magic sai: 0x%08x" % magic)
    # length trong header la do dai KHONG dem (truoc khi dem 0 toi boi
    # 16); datasize la do dai DA dem — chenh nhau < 16 byte 0.
    if length > datasize or datasize - length >= 16:
        raise SignBootError("Superblob length (%d) lech datasize (%d)"
                            % (length, datasize))
    if blob[length:datasize] != b"\x00" * (datasize - length):
        raise SignBootError("Superblob dem khong phai byte 0")
    out = {}
    for i in range(count):
        typ, off = struct.unpack_from(">II", blob, 12 + i * 8)
        if off + 8 > len(blob):
            raise SignBootError("Superblob slot 0x%x vuot qua blob" % typ)
        blen = struct.unpack_from(">I", blob, off + 4)[0]
        out[typ] = blob[off:off + blen]
    return out


def _slot_hash(cd, hash_off, n_special, n):
    """Hash slot dac biet n: nam o hashOffset - n*32."""
    if n > n_special:
        raise SignBootError("CodeDirectory khong co slot %d "
                            "(n_special=%d)" % (n, n_special))
    start = hash_off - n * 32
    return cd[start:start + 32]


def verify_macho_bytes(data, identifier, team_id, cn, entitlements,
                       info_plist_data, code_resources_data,
                       cert_pem=None, tmpdir=None):
    """Kiem tra lai Mach-O da ky: CodeDirectory 0x20400 + hash page
    16 KiB + slot dac biet (1/2/3/5/7) + requirement that + CMS trong
    BlobWrapper (co thuoc tinh cdhash Apple, verify bang openssl).
    Tra True neu dat."""
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == FAT_MAGIC_64:
        raise SignBootError("FAT 64-bit khong ho tro")
    if is_fat(data):
        for a in _parse_fat(data):
            sl = data[a["offset"]:a["offset"] + a["size"]]
            verify_macho_bytes(sl, identifier, team_id, cn, entitlements,
                               info_plist_data, code_resources_data,
                               cert_pem, tmpdir)
        return True
    cmds = _walk_commands(data)
    sig = _find_cmd(cmds, LC_CODE_SIGNATURE)
    if sig is None:
        raise SignBootError("Khong tim thay LC_CODE_SIGNATURE sau khi ky")
    dataoff = struct.unpack_from("<I", data, sig["offset"] + 8)[0]
    blobs = _parse_superblob(data, sig["offset"])
    for need in (0, CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURE):
        if need not in blobs:
            raise SignBootError("Superblob thieu slot 0x%x" % need)
    if entitlements is None:
        if CSSLOT_ENTITLEMENTS in blobs or CSSLOT_DER_ENTITLEMENTS in blobs:
            raise SignBootError("Khong co entitlements ma superblob "
                                "lai co slot 5/7")
    else:
        for need in (CSSLOT_ENTITLEMENTS, CSSLOT_DER_ENTITLEMENTS):
            if need not in blobs:
                raise SignBootError("Superblob thieu slot entitlements "
                                    "0x%x" % need)
    cd = blobs[0]
    if len(cd) < _CD_HEADER_SIZE:
        raise SignBootError("CodeDirectory qua ngan")
    (magic, length, version, cd_flags, hash_off, ident_off,
     n_special, n_code, code_limit) = struct.unpack_from(">9I", cd, 0)
    if magic != CSMAGIC_CODEDIRECTORY:
        raise SignBootError("CodeDirectory magic sai")
    if version != CD_VERSION:
        raise SignBootError("CodeDirectory version 0x%x, can 0x%x"
                            % (version, CD_VERSION))
    if cd_flags != 0:
        raise SignBootError("CodeDirectory flags phai la 0, thay 0x%x"
                            % cd_flags)
    if code_limit != dataoff:
        raise SignBootError("CodeDirectory codeLimit (%d) != dataoff (%d)"
                            % (code_limit, dataoff))
    hash_size, hash_type, _platform, page_size = cd[36], cd[37], cd[38], cd[39]
    if hash_size != 32 or hash_type != 2 or page_size != PAGE_SHIFT:
        raise SignBootError("CodeDirectory khong dung SHA-256 / trang "
                            "16 KiB")
    team_off, = struct.unpack_from(">I", cd, 48)
    ident_end = cd.index(b"\x00", ident_off)
    if cd[ident_off:ident_end].decode("utf-8") != identifier:
        raise SignBootError("CodeDirectory identifier khac %s" % identifier)
    if team_id:
        team_end = cd.index(b"\x00", team_off)
        if cd[team_off:team_end].decode("utf-8") != team_id:
            raise SignBootError("CodeDirectory team khac %s" % team_id)
    exec_base, exec_limit, exec_flags = struct.unpack_from(">3Q", cd, 64)
    text = _segment_64(data, cmds, b"__TEXT")
    if text is None:
        raise SignBootError("Khong tim thay __TEXT de doi chieu")
    if exec_base != text[0] or exec_limit != text[0] + text[1]:
        raise SignBootError("execSegBase/Limit khong khop __TEXT")
    if exec_flags != _exec_flags(_filetype(data), entitlements):
        raise SignBootError("execSegFlags 0x%x khong dung" % exec_flags)
    # Slot dac biet (hashOffset chi ve slot 0).
    requirements = _build_requirements(identifier, cn)
    ent_blob, der_blob = _ent_blobs(entitlements)
    zero = b"\x00" * 32
    want = {
        CSSLOT_INFOSLOT: _sha256(info_plist_data) if info_plist_data else zero,
        CSSLOT_REQUIREMENTS: _sha256(requirements),
        CSSLOT_RESOURCES: _sha256(code_resources_data) if code_resources_data else zero,
        CSSLOT_ENTITLEMENTS: _sha256(ent_blob) if ent_blob is not None else zero,
        CSSLOT_DER_ENTITLEMENTS: _sha256(der_blob) if der_blob is not None else zero,
    }
    for n, w in want.items():
        if n > n_special:
            if w != zero:
                raise SignBootError("CodeDirectory thieu slot %d" % n)
            continue
        if _slot_hash(cd, hash_off, n_special, n) != w:
            raise SignBootError("Hash slot dac biet %d khong khop" % n)
    # Slot 2: blob Requirements that phai dung.
    req_blob = blobs[CSSLOT_REQUIREMENTS]
    if req_blob != requirements:
        raise SignBootError("Blob Requirements khong dung noi dung")
    if ent_blob is not None and blobs[CSSLOT_ENTITLEMENTS] != ent_blob:
        raise SignBootError("Blob entitlements XML khong dung")
    if der_blob is not None and blobs[CSSLOT_DER_ENTITLEMENTS] != der_blob:
        raise SignBootError("Blob entitlements DER khong dung")
    # Hash tung page 16 KiB (page cuoi chi toi codeLimit).
    for i in range(n_code):
        got = cd[hash_off + i * 32: hash_off + (i + 1) * 32]
        end = min((i + 1) * PAGE_SIZE, code_limit)
        if got != _sha256(data[i * PAGE_SIZE:end]):
            raise SignBootError("Hash page %d khong khop" % i)
    # CMS: phai nam trong BlobWrapper, co thuoc tinh cdhash Apple.
    wrapper = blobs[CSSLOT_SIGNATURE]
    wmagic, wlen = struct.unpack_from(">II", wrapper, 0)
    if wmagic != CSMAGIC_BLOBWRAPPER or wlen != len(wrapper):
        raise SignBootError("Slot 0x10000 khong phai BlobWrapper")
    cms = wrapper[8:]
    if b"cdhashes" not in cms:
        raise SignBootError("CMS thieu thuoc tinh cdhashes 9.1")
    for oid_der in (_der_oid("1.2.840.113635.100.9.1"),
                    _der_oid("1.2.840.113635.100.9.2")):
        if oid_der not in cms:
            raise SignBootError("CMS thieu OID cdhash Apple")
    # CMS: neu co cert thi verify bang openssl (detached, -content CD).
    if cert_pem and tmpdir:
        cd_path = os.path.join(tmpdir, "verify_cd.bin")
        cms_path = os.path.join(tmpdir, "verify_cms.der")
        with open(cd_path, "wb") as f:
            f.write(cd)
        with open(cms_path, "wb") as f:
            f.write(cms)
        r = subprocess.run(
            ["openssl", "cms", "-verify", "-noverify", "-binary",
             "-inform", "DER",
             "-in", cms_path, "-content", cd_path, "-out", os.devnull],
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise SignBootError("openssl cms -verify loi: %s"
                                % (r.stderr or r.stdout)[:300])
    return True


def verify_macho_file(path, identifier, team_id, cn, entitlements,
                      info_plist_data, code_resources_data,
                      cert_pem=None, tmpdir=None):
    with open(path, "rb") as f:
        data = f.read()
    return verify_macho_bytes(data, identifier, team_id, cn, entitlements,
                              info_plist_data, code_resources_data,
                              cert_pem, tmpdir)


# ---------------------------------------------------------------- CodeResources

_CR_RULES = {
    "^.*": True,
    "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
    "^.*\\.lproj/locversion.plist$": {"omit": True, "weight": 1100.0},
    "^Base\\.lproj/": {"weight": 1010.0},
    "^version.plist$": True,
}
_CR_RULES2 = {
    ".*\\.dSYM($|/)": {"weight": 11.0},
    "^(.*/)?\\.DS_Store$": {"omit": True, "weight": 2000.0},
    "^.*": True,
    "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
    "^.*\\.lproj/locversion.plist$": {"omit": True, "weight": 1100.0},
    "^Base\\.lproj/": {"weight": 1010.0},
    "^Info\\.plist$": {"omit": True, "weight": 20.0},
    "^PkgInfo$": {"omit": True, "weight": 20.0},
    "^embedded\\.provisionprofile$": {"weight": 20.0},
    "^version\\.plist$": {"weight": 20.0},
}


def _code_resources(bundle_arc, executable, exe_real_rel, inventory):
    """Seal 1 bundle: _CodeSignature/CodeResources (files v1 SHA-1 +
    files2 v2 SHA-256, rules/rules2). inventory: {arc: (kind, data)}
    voi kind = 'file' -> data=(sha1, sha256), 'symlink' -> data=target.
    Bo qua _CodeSignature/ + file thuc thi (ca ten symlink lan duong
    dan that sau khi giai symlink, vi no duoc seal bang CD cua chinh
    no chu khong phai bang CodeResources)."""
    files, files2 = {}, {}
    prefix = bundle_arc + "/"
    for arc in sorted(inventory):
        if not arc.startswith(prefix):
            continue
        rel = arc[len(prefix):]
        if rel.startswith("_CodeSignature/") or rel == executable \
                or rel == exe_real_rel:
            continue
        name = rel.rsplit("/", 1)[-1]
        omit_both = name == ".DS_Store" or rel.endswith(".lproj/locversion.plist")
        omit_v2 = rel in ("Info.plist", "PkgInfo")
        kind, payload = inventory[arc]
        if kind == "symlink":
            if not omit_v2 and not omit_both:
                files2[rel] = {"symlink": payload}
            continue
        sha1, sha256 = payload
        if not omit_both:
            files[rel] = sha1
            if not omit_v2:
                files2[rel] = {"hash2": sha256}
    return _plist_xml({"files": files, "files2": files2,
                       "rules": _CR_RULES, "rules2": _CR_RULES2})


# ---------------------------------------------------------------- Zip writer (copy tho)

_ZIP_LOCAL = 0x04034B50
_ZIP_CENTRAL = 0x02014B50
_ZIP_END = 0x06054B50
_ZIP_END64 = 0x06064B50
_ZIP_LOCATOR64 = 0x07064B50
_MAX32 = 0xFFFFFFFF


def _zip_name(name):
    raw = name.encode("utf-8")
    return raw, 0x800 if not name.isascii() else 0


class _ZipRecord:
    __slots__ = ("name", "flags", "method", "dostime", "dosdate", "crc",
                 "csize", "usize", "offset", "external", "version")

    def __init__(self, name, flags, method, dostime, dosdate, crc, csize,
                 usize, offset, external, version):
        self.name, self.flags, self.method = name, flags, method
        self.dostime, self.dosdate, self.crc = dostime, dosdate, crc
        self.csize, self.usize, self.offset = csize, usize, offset
        self.external, self.version = external, version


class _ZipWriter:
    """Ghi zip: entry moi deflate muc 1 (streaming), entry cu copy tho
    phan nen goc (khong giai nen lai) — giu nguyen symlink/mode/
    kieu nen; ZIP64 khi can."""

    def __init__(self, path):
        self._f = open(path, "wb", buffering=1 << 20)
        self._records = []

    @staticmethod
    def _dos_time(dt):
        if dt is None:
            dt = time.localtime()[:6]
        y, mo, d, h, mi, s = dt[:6]
        y = max(y, 1980)
        return ((h << 11) | (mi << 5) | (s // 2)), \
            (((y - 1980) << 9) | (mo << 5) | d)

    def _local(self, name_b, flags, method, dostime, dosdate, crc, csize,
               usize, external, version, extra=b""):
        off = self._f.tell()
        self._f.write(struct.pack(
            "<IHHHHHIIIHH", _ZIP_LOCAL, version, flags, method, dostime,
            dosdate, crc, min(csize, _MAX32), min(usize, _MAX32),
            len(name_b), len(extra)) + name_b + extra)
        return off

    def add_new(self, name, data, mode, date_time=None):
        """Entry moi: deflate muc 1, viet header truoc roi quay lai
        dien CRC/kich thuoc (file lon khong can giu 2 ban trong RAM)."""
        raw, flags = _zip_name(name)
        dostime, dosdate = self._dos_time(date_time)
        external = (0o100000 | (mode & 0o7777)) << 16
        off = self._local(raw, flags, 8, dostime, dosdate, 0, 0, 0,
                          external, 20)
        comp = zlib.compressobj(1, zlib.DEFLATED, -15)
        crc, usize, csize = 0, 0, 0
        for i in range(0, len(data), 1 << 20):
            chunk = data[i:i + (1 << 20)]
            crc = zlib.crc32(chunk, crc)
            usize += len(chunk)
            out = comp.compress(chunk)
            if out:
                csize += len(out)
                self._f.write(out)
        out = comp.flush()
        csize += len(out)
        self._f.write(out)
        if usize >= _MAX32 or csize >= _MAX32:
            raise SignBootError("Entry %s > 4 GiB, khong ghi duoc" % name)
        end = self._f.tell()
        self._f.seek(off + 14)
        self._f.write(struct.pack("<III", crc, csize, usize))
        self._f.seek(end)
        self._records.append(_ZipRecord(raw, flags, 8, dostime, dosdate,
                                        crc, csize, usize, off, external, 20))

    def copy_raw(self, src, info):
        """Copy 1 entry tu file zip goc ma khong giai nen lai."""
        if info.flag_bits & 1:
            raise SignBootError("Entry %s bi ma hoa" % info.filename)
        src.seek(info.header_offset)
        head = src.read(30)
        if len(head) != 30 or struct.unpack_from("<I", head)[0] != _ZIP_LOCAL:
            raise SignBootError("Local header hong: %s" % info.filename)
        name_len, extra_len = struct.unpack_from("<HH", head, 26)
        src.seek(info.header_offset + 30 + name_len + extra_len)
        raw, flags = _zip_name(info.filename)
        flags |= info.flag_bits & 0x6
        dostime, dosdate = self._dos_time(info.date_time)
        big = info.compress_size >= _MAX32 or info.file_size >= _MAX32
        extra = struct.pack("<HHQQ", 1, 16, info.file_size,
                            info.compress_size) if big else b""
        off = self._local(raw, flags, info.compress_type, dostime, dosdate,
                          info.CRC, info.compress_size, info.file_size,
                          info.external_attr, 45 if big else 20, extra)
        left = info.compress_size
        while left:
            piece = src.read(min(left, 1 << 20))
            if not piece:
                raise SignBootError("Entry %s ket som trong zip goc"
                                    % info.filename)
            self._f.write(piece)
            left -= len(piece)
        self._records.append(_ZipRecord(
            raw, flags, info.compress_type, dostime, dosdate, info.CRC,
            info.compress_size, info.file_size, off, info.external_attr,
            45 if big else 20))

    def finish(self):
        """Viet central directory + EOCD (64 khi can). Tra tong byte."""
        start = self._f.tell()
        for r in self._records:
            fields = []
            usize, csize, off = r.usize, r.csize, r.offset
            if usize >= _MAX32:
                fields.append(usize)
                usize = _MAX32
            if csize >= _MAX32:
                fields.append(csize)
                csize = _MAX32
            if off >= _MAX32:
                fields.append(off)
                off = _MAX32
            extra = struct.pack("<HH%dQ" % len(fields), 1, 8 * len(fields),
                                *fields) if fields else b""
            ver = 45 if fields else r.version
            self._f.write(struct.pack(
                "<IHHHHHHIIIHHHHHII", _ZIP_CENTRAL, 0x0300 | ver, ver,
                r.flags, r.method, r.dostime, r.dosdate, r.crc, csize,
                usize, len(r.name), len(extra), 0, 0, 0, r.external,
                off) + r.name + extra)
        end = self._f.tell()
        count, size = len(self._records), end - start
        if count >= 0xFFFF or size >= _MAX32 or start >= _MAX32:
            self._f.write(struct.pack("<IQHHIIQQQQ", _ZIP_END64, 44,
                                      0x032D, 45, 0, 0, count, count, size,
                                      start))
            self._f.write(struct.pack("<IIQI", _ZIP_LOCATOR64, 0, end, 1))
            self._f.write(struct.pack("<IHHHHIIH", _ZIP_END, 0, 0,
                                      0xFFFF, 0xFFFF, _MAX32, _MAX32, 0))
        else:
            self._f.write(struct.pack("<IHHHHIIH", _ZIP_END, 0, 0,
                                      count, count, size, start, 0))
        total = self._f.tell()
        self._f.close()
        return total

# ---------------------------------------------------------------- Ky ca IPA

_APPLE_DOUBLE_MAGIC = b"\x00\x05\x16\x07"


def _is_symlink_info(info):
    return ((info.external_attr >> 16) & 0o170000) == 0o120000


def _entry_mode(info):
    mode = (info.external_attr >> 16) & 0o7777
    return mode if mode else 0o644


def _resolve_arc(arc, orig, zf):
    """Theo symlink trong IPA goc (toi da 8 nac), KE CA symlink o
    giua duong dan (vd Versions/Current -> A). Tra arc that."""
    seen = set()
    for _ in range(8):
        if arc in seen:
            raise SignBootError("Symlink vong tron: %s" % arc)
        seen.add(arc)
        parts = arc.split("/")
        changed = False
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            info = orig.get(prefix)
            if info is None or not _is_symlink_info(info):
                continue
            target = zf.read(prefix).decode("utf-8", "replace")
            if target.startswith("/"):
                raise SignBootError("Symlink tuyet doi: %s -> %s"
                                    % (prefix, target))
            base = "/".join(parts[:i - 1])
            rest = parts[i:]
            new_prefix = os.path.normpath(
                os.path.join(base, target)).replace(os.sep, "/")
            arc = "/".join([new_prefix] + rest) if rest else new_prefix
            changed = True
            break
        if not changed:
            return arc
    raise SignBootError("Symlink qua sau: %s" % arc)


def _read_work_file(work, arc, orig, zf):
    """Doc file trong thu muc giai nen, giai symlink truoc (vi
    extractall bien symlink thanh file thuong chua duong dan dich)."""
    real = _resolve_arc(arc, orig, zf)
    with open(os.path.join(work, *real.split("/")), "rb") as f:
        return f.read()


def _rewrite_bundle_id(info, old_id, new_id):
    """Doi CFBundleIdentifier + BGTask ID theo tien to cu -> moi.
    Tra True neu co doi."""
    changed = False
    if info.get("CFBundleIdentifier") == old_id:
        info["CFBundleIdentifier"] = new_id
        changed = True
    tasks = info.get("BGTaskSchedulerPermittedIdentifiers")
    if isinstance(tasks, list):
        new_tasks = []
        for t in tasks:
            if isinstance(t, str) and t.startswith(old_id):
                new_tasks.append(new_id + t[len(old_id):])
                changed = True
            else:
                new_tasks.append(t)
        info["BGTaskSchedulerPermittedIdentifiers"] = new_tasks
    return changed


def _extension_identifier(ext, main_old, main_new):
    """ID moi cho appex duoi ID app moi (nhu siboot)."""
    if ext.startswith(main_old + "."):
        return "%s.%s" % (main_new, ext[len(main_old) + 1:])
    return "%s.%s" % (main_new, ext.rsplit(".", 1)[-1] or "extension")


def _scan_bundles(work, orig, zf):
    """Tim cac bundle (.app/.appex/.framework) duoi Payload/ trong
    thu muc giai nen. Tra list dict {dir, kind, id, executable,
    exe_real, exe_real_rel, info, info_arc}."""
    bundles = []
    for root, dirs, _files in os.walk(work):
        for d in sorted(dirs):
            if not (d.endswith(".app") or d.endswith(".appex")
                    or d.endswith(".framework")):
                continue
            full = os.path.join(root, d)
            arc = os.path.relpath(full, work).replace(os.sep, "/")
            if not arc.startswith("Payload/"):
                continue
            info, info_arc = None, None
            for cand in (arc + "/Info.plist",
                         arc + "/Versions/A/Resources/Info.plist",
                         arc + "/Versions/Current/Resources/Info.plist"):
                try:
                    real = _resolve_arc(cand, orig, zf)
                except SignBootError:
                    continue
                p = os.path.join(work, *real.split("/"))
                if not os.path.isfile(p):
                    continue
                try:
                    with open(p, "rb") as f:
                        info = plistlib.load(f)
                    info_arc = real
                except Exception:
                    info = None
                break
            if not isinstance(info, dict):
                continue
            exe = info.get("CFBundleExecutable")
            bid = info.get("CFBundleIdentifier")
            if not exe or not bid:
                continue
            exe_arc = arc + "/" + exe
            try:
                exe_real = _resolve_arc(exe_arc, orig, zf)
            except SignBootError:
                exe_real = exe_arc
            kind = ("app" if d.endswith(".app") else
                    "extension" if d.endswith(".appex") else "framework")
            bundles.append({
                "dir": arc, "kind": kind, "id": str(bid),
                "executable": str(exe), "exe_real": exe_real,
                "exe_real_rel": exe_real[len(arc) + 1:],
                "info": info, "info_arc": info_arc,
            })
    return bundles


def _loose_macho_files(bundle, bundles, work, orig):
    """File Mach-O trong bundle, tru file thuc thi chinh (ca duong
    dan that sau symlink) + file trong bundle long nhau + symlink."""
    nested = [b["dir"] + "/" for b in bundles
              if b["dir"] != bundle["dir"]
              and b["dir"].startswith(bundle["dir"] + "/")]
    found = []
    base = os.path.join(work, *bundle["dir"].split("/"))
    for root, _dirs, files in os.walk(base):
        for name in sorted(files):
            p = os.path.join(root, name)
            arc = os.path.relpath(p, work).replace(os.sep, "/")
            if arc == bundle["exe_real"]:
                continue
            if any(arc.startswith(n) for n in nested):
                continue
            if arc.startswith(bundle["dir"] + "/_CodeSignature/"):
                continue
            info = orig.get(arc)
            if info is not None and _is_symlink_info(info):
                continue
            try:
                with open(p, "rb") as f:
                    head = f.read(4)
            except OSError:
                continue
            if head in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
                found.append(arc)
    return sorted(found)


def _inventory(bundle_arc, work, orig, zf):
    """{arc: ('file', (sha1, sha256)) | ('symlink', target)} cho moi
    file duoi bundle — dung de tinh CodeResources."""
    inv = {}
    base = os.path.join(work, *bundle_arc.split("/"))
    for root, _dirs, files in os.walk(base):
        for name in files:
            p = os.path.join(root, name)
            arc = os.path.relpath(p, work).replace(os.sep, "/")
            info = orig.get(arc)
            if info is not None and _is_symlink_info(info):
                inv[arc] = ("symlink",
                            zf.read(arc).decode("utf-8", "replace"))
                continue
            h1, h2 = hashlib.sha1(), hashlib.sha256()
            with open(p, "rb") as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    h1.update(chunk)
                    h2.update(chunk)
            inv[arc] = ("file", (h1.digest(), h2.digest()))
    return inv


def _drop_set(infos, app_arc, zf):
    """Ten entry can bo khoi IPA: __MACOSX/, file ._ AppleDouble,
    app Watch, _CodeSignature/ cu."""
    drop = set()
    for info in infos:
        name = info.filename
        if name.startswith("__MACOSX/") or name == "__MACOSX":
            drop.add(name)
            continue
        if "/_CodeSignature/" in name or name.endswith("/_CodeSignature"):
            drop.add(name)
            continue
        if name.startswith(app_arc + "/Watch/") or name == app_arc + "/Watch":
            drop.add(name)
            continue
        base = name.rsplit("/", 1)[-1]
        if base.startswith("._") and not name.endswith("/"):
            try:
                with zf.open(info) as f:
                    if f.read(4) == _APPLE_DOUBLE_MAGIC:
                        drop.add(name)
            except Exception:
                pass
    return drop


def sign_ipa(ipa_path, prov_path, cert_pem, key_path, out_ipa):
    """Ky IPA (tu chu, khong dung zsign). Tra duong dan IPA da ky."""
    if not os.path.exists(ipa_path):
        raise SignBootError("Khong tim thay IPA: %s" % ipa_path)
    if not os.path.exists(prov_path):
        raise SignBootError("Khong tim thay .mobileprovision: %s" % prov_path)
    if not os.path.exists(cert_pem) or not os.path.exists(key_path):
        raise SignBootError("Khong tim thay cert/key PEM de ky")
    with open(prov_path, "rb") as f:
        prov_data = f.read()
    prov = _provision_plist(prov_data)
    ent = prov.get("Entitlements") or {}
    if not isinstance(ent, dict):
        raise SignBootError("Profile khong co Entitlements dang dict")
    team_id = _provision_team_id(prov_data)
    if not team_id:
        raise SignBootError("Profile khong co TeamIdentifier")
    # Profile phai danh cho dung App ID cua portal (tru wildcard).
    want_app_id = "%s.%s" % (team_id, TARGET_BUNDLE_ID)
    have_app_id = str(ent.get("application-identifier") or "")
    if have_app_id and not have_app_id.endswith(".*") \
            and have_app_id != want_app_id:
        raise SignBootError(
            "Profile nay danh cho App ID %s, khong phai %s — tao lai "
            "profile cho %s" % (have_app_id, want_app_id, TARGET_BUNDLE_ID))
    identity = _load_identity(cert_pem, key_path, team_id)
    try:
        zf = zipfile.ZipFile(ipa_path)
    except (zipfile.BadZipFile, OSError, ValueError):
        raise SignBootError("File nay khong phai IPA (zip hong)")
    with zf:
        infos = zf.infolist()
        orig = {i.filename: i for i in infos}
        for name in orig:
            if name.startswith("/") or ".." in name.split("/"):
                raise SignBootError("Duong dan khong an toan trong IPA: %s"
                                    % name)
        mains = [i.filename[len("Payload/"):-1] for i in infos
                 if i.filename.startswith("Payload/")
                 and i.filename.endswith(".app/")
                 and i.filename.count("/") == 2]
        if not mains:
            # Zip co the khong co entry thu muc: tim tu file ben trong.
            mains = sorted({n.split("/")[1] for n in orig
                            if n.startswith("Payload/")
                            and n.split("/")[1].endswith(".app")})
        if not mains:
            raise SignBootError("IPA khong co Payload/*.app")
        app_arc = "Payload/" + mains[0]
        drop = _drop_set(infos, app_arc, zf)
        work = os.path.join(os.path.dirname(out_ipa) or ".", "signboot-work")
        if os.path.exists(work):
            shutil.rmtree(work)
        os.makedirs(work)
        try:
            zf.extractall(work)
            # Bo file thua trong thu muc giai nen (khop drop set).
            for name in sorted(drop, reverse=True):
                p = os.path.join(work, *name.rstrip("/").split("/"))
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                elif os.path.exists(p):
                    os.remove(p)
            bundles = _scan_bundles(work, orig, zf)
            main = next((b for b in bundles
                         if b["kind"] == "app" and b["dir"] == app_arc), None)
            if main is None:
                raise SignBootError("Khong doc duoc Info.plist cua %s"
                                    % app_arc)
            main_old_id = main["id"]
            changed = {}  # arc -> (data, mode)

            def _remember(arc, data):
                info = orig.get(arc)
                changed[arc] = (data, _entry_mode(info) if info else 0o644)

            # Viet lai bundle ID: app chinh + appex (framework giu nguyen).
            for b in bundles:
                did = False
                if b["kind"] == "app" and b["id"] != TARGET_BUNDLE_ID:
                    did = _rewrite_bundle_id(b["info"], b["id"],
                                             TARGET_BUNDLE_ID)
                    b["id"] = TARGET_BUNDLE_ID
                elif b["kind"] == "extension":
                    new_id = _extension_identifier(b["id"], main_old_id,
                                                   TARGET_BUNDLE_ID)
                    if new_id != b["id"]:
                        did = _rewrite_bundle_id(b["info"], b["id"], new_id)
                        b["id"] = new_id
                if did:
                    _write_info_plist(work, b, orig, zf, _remember)
            # Profile + entitlements vao app chinh.
            with open(os.path.join(work, *main["dir"].split("/"),
                                   "embedded.mobileprovision"), "wb") as f:
                f.write(prov_data)
            _remember(main["dir"] + "/embedded.mobileprovision", prov_data)
            ent_plist = _plist_xml(ent)
            with open(os.path.join(work, *main["dir"].split("/"),
                                   "archived-expanded-entitlements.xcent"),
                      "wb") as f:
                f.write(ent_plist)
            _remember(main["dir"] + "/archived-expanded-entitlements.xcent",
                      ent_plist)
            # Ky tu trong ra ngoai (bundle sau ky truoc).
            bundles.sort(key=lambda b: b["dir"].count("/"), reverse=True)
            tmpdir = tempfile.mkdtemp(prefix="signboot-sign-")
            try:
                for b in bundles:
                    # File Mach-O le (dylib, helper) trong bundle.
                    for arc in _loose_macho_files(b, bundles, work, orig):
                        name = arc.rsplit("/", 1)[-1]
                        loose_path = os.path.join(work, *arc.split("/"))
                        with open(loose_path, "rb") as f:
                            loose_data = f.read()
                        uuid = _macho_uuid(loose_data)
                        loose_id = "%s-%s" % (name, uuid) if uuid else name
                        log("  Ky file le %s ..." % arc)
                        sign_macho_file(loose_path, loose_id, team_id, None,
                                        None, None, identity)
                        verify_macho_file(loose_path, loose_id, team_id,
                                          identity.cn, None, None, None,
                                          cert_pem, tmpdir)
                        with open(loose_path, "rb") as f:
                            _remember(arc, f.read())
                    # Seal bundle roi moi ky file thuc thi chinh.
                    resources = _code_resources(
                        b["dir"], b["executable"], b["exe_real_rel"],
                        _inventory(b["dir"], work, orig, zf))
                    info_data = _read_work_file(work, b["info_arc"], orig, zf)
                    exe_path = os.path.join(work, *b["exe_real"].split("/"))
                    bid = b["id"]
                    ent_here = ent if b["kind"] in ("app", "extension") else None
                    log("  Ky %s (%s)..." % (b["exe_real"], bid))
                    sign_macho_file(exe_path, bid, team_id, ent_here,
                                    info_data, resources, identity)
                    verify_macho_file(exe_path, bid, team_id, identity.cn,
                                      ent_here, info_data, resources,
                                      cert_pem, tmpdir)
                    with open(exe_path, "rb") as f:
                        _remember(b["exe_real"], f.read())
                    cr_arc = b["dir"] + "/_CodeSignature/CodeResources"
                    cr_path = os.path.join(work, *cr_arc.split("/"))
                    os.makedirs(os.path.dirname(cr_path), exist_ok=True)
                    with open(cr_path, "wb") as f:
                        f.write(resources)
                    _remember(cr_arc, resources)
                ok("Da ky xong %d bundle, tu kiem tra deu dat" % len(bundles))
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)
            # Dong goi lai: entry khong doi copy tho, entry doi viet moi.
            if os.path.exists(out_ipa):
                os.remove(out_ipa)
            tmp_out = out_ipa + ".tmp"
            if os.path.exists(tmp_out):
                os.remove(tmp_out)
            with open(ipa_path, "rb") as src:
                zw = _ZipWriter(tmp_out)
                try:
                    for info in infos:
                        name = info.filename
                        if name in changed:
                            # File da doi (ky lai / viet lai / CodeResources
                            # moi) luon thang drop set: ten giong file cu
                            # nhung noi dung la moi.
                            data, mode = changed[name]
                            zw.add_new(name, data, mode, info.date_time)
                        elif name in drop:
                            continue
                        else:
                            zw.copy_raw(src, info)
                    for name in sorted(changed):
                        if name not in orig:
                            data, mode = changed[name]
                            zw.add_new(name, data, mode, None)
                    zw.finish()
                except BaseException:
                    try:
                        os.remove(tmp_out)
                    except OSError:
                        pass
                    raise
            os.replace(tmp_out, out_ipa)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    ok("Da tao IPA da ky: %s" % out_ipa)
    return out_ipa


def _write_info_plist(work, bundle, orig, zf, remember):
    """Ghi lai Info.plist cua bundle neu bundle ID da doi (giu dang
    binary/XML nhu cu)."""
    info = bundle["info"]
    info_arc = bundle["info_arc"]
    try:
        old_data = _read_work_file(work, info_arc, orig, zf)
    except OSError:
        return
    binary = old_data.startswith(b"bplist00")
    new_data = plistlib.dumps(
        info, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML,
        sort_keys=True)
    if new_data == old_data:
        return
    real = _resolve_arc(info_arc, orig, zf)
    with open(os.path.join(work, *real.split("/")), "wb") as f:
        f.write(new_data)
    remember(real, new_data)

# ---------------------------------------------------------------- Tu test offline

def _make_test_macho64(slack=40):
    """Tao Mach-O 64-bit toi thieu de test (khong phai file that cua app).
    __TEXT co 1 section __text, __LINKEDIT rong, LC_SYMTAB rong.
    slack = khoang trong sau load commands (du -> chen LC tai cho,
    khong du -> dich file)."""
    code = b"\x55\x48\x89\xe5\xb8\x2a\x00\x00\x00\x5d\xc3" * 8
    ncmds = 3
    sizeofcmds = 152 + 72 + 24
    hdr_len = 32 + sizeofcmds
    text_off = (hdr_len + slack + 7) // 8 * 8
    linkedit_off = (text_off + len(code) + 7) // 8 * 8
    data = bytearray(linkedit_off)
    struct.pack_into("<8I", data, 0, MH_MAGIC_64, 0x0100000C, 0, 0x2,
                     ncmds, sizeofcmds, 0, 0)
    o = 32
    struct.pack_into("<II", data, o, LC_SEGMENT_64, 152)
    data[o + 8:o + 24] = b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQQQIIII", data, o + 24, 0x100000000, text_off,
                     0, text_off, 0x7, 0x5, 1, 0)
    so = o + 72
    data[so:so + 16] = b"__text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    data[so + 16:so + 32] = b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQIIIIIIII", data, so + 32, 0x100000000, len(code),
                     text_off, 2, 0, 0, 0x80000400, 0, 0, 0)
    o = 32 + 152
    struct.pack_into("<II", data, o, LC_SEGMENT_64, 72)
    data[o + 8:o + 24] = b"__LINKEDIT\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQQQIIII", data, o + 24,
                     0x100000000 + linkedit_off, 0, linkedit_off, 0,
                     0x7, 0x1, 0, 0)
    o = 32 + 152 + 72
    struct.pack_into("<IIIIII", data, o, LC_SYMTAB, 24, 0, 0, 0, 0)
    data[text_off:text_off + len(code)] = code
    return bytes(data)


def _make_test_fat():
    """FAT 2 slice (arm64 + arm64 subtype 2)."""
    s1 = _make_test_macho64(slack=40)
    s2 = bytearray(_make_test_macho64(slack=0))
    struct.pack_into("<I", s2, 8, 2)
    out = bytearray(struct.pack(">II", FAT_MAGIC, 2) + b"\x00" * 40)
    entries = []
    for sl in (s1, bytes(s2)):
        pos = (len(out) + 4095) // 4096 * 4096
        out += b"\x00" * (pos - len(out))
        entries.append((pos, len(sl)))
        out += sl
    for i, (pos, ln) in enumerate(entries):
        struct.pack_into(">IIIII", out, 8 + i * 20,
                         0x0100000C, i, pos, ln, 12)
    return bytes(out)


def _make_test_cert(tmpdir):
    """Cert + key test tu ky bang openssl (CN=signboot-test)."""
    cert = os.path.join(tmpdir, "test-cert.pem")
    key = os.path.join(tmpdir, "test-key.pem")
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
         "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=signboot-test"],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SignBootError("Tu test ky: khong tao duoc cert test: %s"
                            % (r.stderr or r.stdout)[:200])
    return cert, key


def _check_signed_structure(path, identifier, team, cn, ent, info,
                            resources, cert, tmpdir):
    """Kiem tra cau truc chu ky moi (0x20400 / 16 KiB / slot 7 /
    BlobWrapper / CMS cdhash / openssl -CAfile)."""
    with open(path, "rb") as f:
        data = f.read()
    cmds = _walk_commands(data)
    sig = _find_cmd(cmds, LC_CODE_SIGNATURE)
    blobs = _parse_superblob(data, sig["offset"])
    cd = blobs[0]
    (magic, _length, version, flags, hash_off, _ident_off,
     n_special, _n_code, _code_limit) = struct.unpack_from(">9I", cd, 0)
    assert magic == CSMAGIC_CODEDIRECTORY
    assert version == 0x20400, "CodeDirectory phai la 0x20400, thay 0x%x" % version
    assert flags == 0, "CodeDirectory flags phai la 0"
    assert cd[39] == PAGE_SHIFT, "pageSize phai la 14 (16 KiB)"
    assert n_special == 7, "n_special phai la 7 (co slot DER entitlements)"
    assert hash_off - 7 * 32 == _CD_HEADER_SIZE + len(identifier) + 1 + len(team) + 1, \
        "hashOffset phai chi ve slot 0"
    exec_flags, = struct.unpack_from(">Q", cd, 80)
    assert exec_flags == 1, "execSegFlags cua MH_EXECUTE phai la 1"
    ent_blob, der_blob = _ent_blobs(ent)
    assert blobs[CSSLOT_ENTITLEMENTS] == ent_blob, "slot 5 phai la ca blob"
    assert blobs[CSSLOT_DER_ENTITLEMENTS] == der_blob, "slot 7 phai la DER"
    assert der_blob[8] == 0x70, "DER entitlements phai mo dau bang 0x70"
    assert b"application-identifier" in der_blob
    assert _slot_hash(cd, hash_off, n_special, CSSLOT_RESOURCES) == \
        _sha256(resources), "slot 3 phai la hash CodeResources"
    req = blobs[CSSLOT_REQUIREMENTS]
    assert req[:4] == struct.pack(">I", CSMAGIC_REQUIREMENTS)
    assert identifier.encode() in req and cn.encode() in req, \
        "Requirements phai chua identifier + CN"
    wrapper = blobs[CSSLOT_SIGNATURE]
    assert wrapper[:4] == struct.pack(">I", CSMAGIC_BLOBWRAPPER), \
        "slot 0x10000 phai la BlobWrapper"
    cms = wrapper[8:]
    assert b"cdhashes" in cms, "CMS thieu cdhashes 9.1"
    cd_path = os.path.join(tmpdir, "struct_cd.bin")
    cms_path = os.path.join(tmpdir, "struct_cms.der")
    with open(cd_path, "wb") as f:
        f.write(cd)
    with open(cms_path, "wb") as f:
        f.write(cms)
    # CMS detached: verify KHONG kem -content phai LOI.
    r = subprocess.run(["openssl", "cms", "-verify", "-noverify", "-binary",
                        "-inform", "DER", "-in", cms_path, "-out",
                        os.devnull],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode != 0, "CMS van chua content (khong detached)"
    # Verify ca chuoi voi cert test lam CA (cert tu ky).
    r = subprocess.run(["openssl", "cms", "-verify", "-CAfile", cert,
                        "-binary", "-inform", "DER", "-in", cms_path,
                        "-content", cd_path, "-out", os.devnull],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, \
        "openssl cms -verify -CAfile loi: %s" % (r.stderr or r.stdout)[:300]


def selftest_signer(tmpdir):
    """Tu test ky Mach-O offline: tao cert test + Mach-O test, ky,
    tu kiem tra, ca FAT va ky lai. Can openssl + cryptography.
    Tra True neu dat."""
    cert, key = _make_test_cert(tmpdir)
    ent = {"application-identifier": "TEAMID1234.com.hoang.signdev",
           "com.apple.developer.team-identifier": "TEAMID1234",
           "get-task-allow": True,
           "keychain-access-groups": ["TEAMID1234.com.hoang.signdev"]}
    info = plistlib.dumps(
        {"CFBundleIdentifier": "com.hoang.signdev",
         "CFBundleExecutable": "SignDev"}, fmt=plistlib.FMT_XML)
    resources = _plist_xml({"files": {}, "files2": {},
                            "rules": _CR_RULES, "rules2": _CR_RULES2})
    identity = _load_identity(cert, key, "TEAMID1234")
    assert identity.cn == "signboot-test", identity.cn
    for name, slack in (("slack", 40), ("shift", 0)):
        p = os.path.join(tmpdir, "test-%s" % name)
        with open(p, "wb") as f:
            f.write(_make_test_macho64(slack=slack))
        sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                        resources, identity)
        verify_macho_file(p, "com.hoang.signdev", "TEAMID1234",
                          "signboot-test", ent, info, resources,
                          cert, tmpdir)
        _check_signed_structure(p, "com.hoang.signdev", "TEAMID1234",
                                "signboot-test", ent, info, resources,
                                cert, tmpdir)
        # Ky lai (dung lai LC_CODE_SIGNATURE cu).
        sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                        resources, identity)
        verify_macho_file(p, "com.hoang.signdev", "TEAMID1234",
                          "signboot-test", ent, info, resources,
                          cert, tmpdir)
    # FAT: 2 slice.
    p = os.path.join(tmpdir, "test-fat")
    with open(p, "wb") as f:
        f.write(_make_test_fat())
    sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                    resources, identity)
    verify_macho_file(p, "com.hoang.signdev", "TEAMID1234",
                      "signboot-test", ent, info, resources, cert, tmpdir)
    # Khong co entitlements: slot 5/7 vang, slot 3 van co.
    p = os.path.join(tmpdir, "test-noent")
    with open(p, "wb") as f:
        f.write(_make_test_macho64(slack=40))
    sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", None, info,
                    resources, identity)
    verify_macho_file(p, "com.hoang.signdev", "TEAMID1234",
                      "signboot-test", None, info, resources, cert, tmpdir)
    # FAT_CIGAM (little-endian) doc dung offset/size.
    le = bytearray(struct.pack(">I", FAT_CIGAM) + struct.pack("<I", 1)
                   + b"\x00" * 20)
    struct.pack_into("<IIIII", le, 8, 0x0100000C, 0, 48, 100, 12)
    _archs = _parse_fat(bytes(le))
    assert _archs and _archs[0]["offset"] == 48 and _archs[0]["size"] == 100, _archs
    assert _parse_fat(struct.pack(">II", FAT_MAGIC, 1) + b"\x00" * 20) is not None
    return True


def _raw_entry_bytes(zip_path, name):
    """Phan nen tho cua 1 entry trong zip (doc qua local header)."""
    with zipfile.ZipFile(zip_path) as z:
        info = z.getinfo(name)
        with open(zip_path, "rb") as f:
            f.seek(info.header_offset)
            head = f.read(30)
            nlen, elen = struct.unpack_from("<HH", head, 26)
            f.seek(info.header_offset + 30 + nlen + elen)
            return f.read(info.compress_size)


def _make_test_ipa(tmpdir, cert, key):
    """IPA gia: app + framework (executable la symlink) + appex +
    dylib le + Watch + __MACOSX/ + . _ + _CodeSignature cu + file lon.
    Tra duong dan IPA + provision (CMS that)."""
    app = "Payload/TestApp.app"
    stage = os.path.join(tmpdir, "stage")

    def _w(rel, data, mode=0o644):
        p = os.path.join(stage, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)

    _w(app + "/Info.plist", plistlib.dumps(
        {"CFBundleIdentifier": "com.example.TestApp",
         "CFBundleExecutable": "TestApp", "CFBundleName": "TestApp",
         "BGTaskSchedulerPermittedIdentifiers": ["com.example.TestApp.bg"],
         "CFBundleShortVersionString": "1.0"}, fmt=plistlib.FMT_XML))
    _w(app + "/TestApp", _make_test_macho64(slack=40), 0o755)
    _w(app + "/libHelper.dylib", _make_test_macho64(slack=40), 0o755)
    _w(app + "/Assets/big.bin", os.urandom(3 << 20))
    _w(app + "/Assets/small.txt", b"hello signboot")
    _w(app + "/.DS_Store", b"junk")
    fw = app + "/Frameworks/Foo.framework"
    _w(fw + "/Info.plist", plistlib.dumps(
        {"CFBundleIdentifier": "com.example.Foo",
         "CFBundleExecutable": "Foo"}, fmt=plistlib.FMT_XML))
    _w(fw + "/Versions/A/Foo", _make_test_fat(), 0o755)
    _w(fw + "/_CodeSignature/CodeResources", b"stale")
    _w(app + "/_CodeSignature/CodeResources", b"stale")
    _w(app + "/Watch/WatchApp.app/Info.plist", plistlib.dumps(
        {"CFBundleIdentifier": "com.example.TestApp.watch",
         "CFBundleExecutable": "WatchApp"}, fmt=plistlib.FMT_XML))
    _w(app + "/Watch/WatchApp.app/WatchApp", _make_test_macho64(slack=40),
       0o755)
    _w("__MACOSX/" + app + "/._TestApp", _APPLE_DOUBLE_MAGIC + b"junk")
    _w(app + "/._TestApp", _APPLE_DOUBLE_MAGIC + b"junk")
    ap = app + "/PlugIns/Widget.appex"
    _w(ap + "/Info.plist", plistlib.dumps(
        {"CFBundleIdentifier": "com.example.TestApp.Widget",
         "CFBundleExecutable": "Widget"}, fmt=plistlib.FMT_XML))
    _w(ap + "/Widget", _make_test_macho64(slack=0), 0o755)
    ipa_path = os.path.join(tmpdir, "test.ipa")
    symlinks = {
        fw + "/Foo": "Versions/Current/Foo",
        fw + "/Versions/Current": "A",
    }
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(stage):
            dirs.sort()
            for d in sorted(dirs):
                arc = os.path.relpath(os.path.join(root, d), stage)
                arc = arc.replace(os.sep, "/")
                zi = zipfile.ZipInfo(arc + "/")
                zi.create_system = 3
                zi.external_attr = (0o40755 << 16)
                z.writestr(zi, b"")
            for name in sorted(files):
                p = os.path.join(root, name)
                arc = os.path.relpath(p, stage).replace(os.sep, "/")
                with open(p, "rb") as f:
                    data = f.read()
                zi = zipfile.ZipInfo(arc)
                zi.create_system = 3
                mode = 0o755 if os.access(p, os.X_OK) else 0o644
                zi.external_attr = ((0o100000 | mode) << 16)
                zi.compress_type = (zipfile.ZIP_STORED
                                    if arc.endswith("small.txt")
                                    else zipfile.ZIP_DEFLATED)
                z.writestr(zi, data)
        # Symlink khong co tren dia (chi co trong zip): viet rieng.
        for arc, target in sorted(symlinks.items()):
            zi = zipfile.ZipInfo(arc)
            zi.create_system = 3
            zi.external_attr = (0o120777 << 16)
            zi.compress_type = zipfile.ZIP_STORED
            z.writestr(zi, target.encode("utf-8"))
    prov_plist = plistlib.dumps({
        "AppIDName": "SignDev",
        "ApplicationIdentifierPrefix": ["TEAMID1234"],
        "TeamIdentifier": ["TEAMID1234"],
        "TeamName": "Test",
        "Entitlements": {
            "application-identifier": "TEAMID1234.com.hoang.signdev",
            "com.apple.developer.team-identifier": "TEAMID1234",
            "get-task-allow": True,
            "keychain-access-groups": ["TEAMID1234.com.hoang.signdev"],
        },
        "ExpirationDate": datetime.datetime(2026, 12, 15, 0, 0, 0),
        "Name": "SignDev profile",
    }, fmt=plistlib.FMT_XML)
    prov_in = os.path.join(tmpdir, "prov.plist")
    with open(prov_in, "wb") as f:
        f.write(prov_plist)
    prov_path = os.path.join(tmpdir, "test.mobileprovision")
    r = subprocess.run(
        ["openssl", "cms", "-sign", "-binary", "-nodetach", "-md", "sha256",
         "-outform", "DER", "-signer", cert, "-inkey", key,
         "-in", prov_in, "-out", prov_path],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not os.path.exists(prov_path):
        with open(prov_path, "wb") as f:
            f.write(prov_plist)
    return ipa_path, prov_path


def selftest_sign_ipa(tmpdir):
    """Tu test ky ca IPA offline: viet lai ID, bo Watch/__MACOSX/
    ._/_CodeSignature cu, seal CodeResources, giu symlink, copy tho
    entry khong doi, ky lai duoc. Tra True neu dat."""
    cert, key = _make_test_cert(tmpdir)
    ipa_path, prov_path = _make_test_ipa(tmpdir, cert, key)
    out_ipa = os.path.join(tmpdir, "signed.ipa")
    sign_ipa(ipa_path, prov_path, cert, key, out_ipa)
    with zipfile.ZipFile(out_ipa) as z:
        names = z.namelist()
        assert not any(n.startswith("__MACOSX/") for n in names), names
        assert not any("/Watch/" in n for n in names), names
        assert not any(n.rsplit("/", 1)[-1].startswith("._") for n in names), names
        assert "Payload/TestApp.app/embedded.mobileprovision" in names
        assert "Payload/TestApp.app/archived-expanded-entitlements.xcent" in names
        assert "Payload/TestApp.app/_CodeSignature/CodeResources" in names
        assert ("Payload/TestApp.app/Frameworks/Foo.framework/"
                "_CodeSignature/CodeResources") in names
        assert ("Payload/TestApp.app/PlugIns/Widget.appex/"
                "_CodeSignature/CodeResources") in names
        info = plistlib.loads(z.read("Payload/TestApp.app/Info.plist"))
        assert info["CFBundleIdentifier"] == TARGET_BUNDLE_ID, info
        assert info["BGTaskSchedulerPermittedIdentifiers"] == \
            [TARGET_BUNDLE_ID + ".bg"], info
        winfo = plistlib.loads(z.read(
            "Payload/TestApp.app/PlugIns/Widget.appex/Info.plist"))
        assert winfo["CFBundleIdentifier"] == TARGET_BUNDLE_ID + ".Widget", winfo
        finfo = plistlib.loads(z.read(
            "Payload/TestApp.app/Frameworks/Foo.framework/Info.plist"))
        assert finfo["CFBundleIdentifier"] == "com.example.Foo", finfo
        # Symlink giu nguyen dang symlink (khong thanh ban copy).
        for arc, target in (
                ("Payload/TestApp.app/Frameworks/Foo.framework/Foo",
                 "Versions/Current/Foo"),
                ("Payload/TestApp.app/Frameworks/Foo.framework/Versions/Current",
                 "A")):
            zi = z.getinfo(arc)
            assert ((zi.external_attr >> 16) & 0o170000) == 0o120000, arc
            assert z.read(arc).decode() == target, arc
        # Entry khong doi: phan nen tho giong het ban goc.
        for arc in ("Payload/TestApp.app/Assets/big.bin",
                    "Payload/TestApp.app/Assets/small.txt"):
            assert _raw_entry_bytes(ipa_path, arc) == \
                _raw_entry_bytes(out_ipa, arc), arc
        # CodeResources cua app: co file lon, khong co file thuc thi.
        cr = plistlib.loads(z.read(
            "Payload/TestApp.app/_CodeSignature/CodeResources"))
        assert "Assets/big.bin" in cr["files"], cr["files"].keys()
        assert "TestApp" not in cr["files"]
        assert ".DS_Store" not in cr["files"]
        assert "Info.plist" in cr["files"] and "Info.plist" not in cr["files2"]
        # Tu kiem tra lai cac Mach-O da ky trong IPA ra.
        ent = {"application-identifier": "TEAMID1234.com.hoang.signdev",
               "com.apple.developer.team-identifier": "TEAMID1234",
               "get-task-allow": True,
               "keychain-access-groups": ["TEAMID1234.com.hoang.signdev"]}
        app_cr = z.read("Payload/TestApp.app/_CodeSignature/CodeResources")
        app_info = z.read("Payload/TestApp.app/Info.plist")
        verify_macho_bytes(z.read("Payload/TestApp.app/TestApp"),
                           TARGET_BUNDLE_ID, "TEAMID1234", "signboot-test",
                           ent, app_info, app_cr, cert, tmpdir)
        fw_cr = z.read("Payload/TestApp.app/Frameworks/Foo.framework/"
                       "_CodeSignature/CodeResources")
        fw_info = z.read("Payload/TestApp.app/Frameworks/Foo.framework/"
                         "Info.plist")
        verify_macho_bytes(z.read("Payload/TestApp.app/Frameworks/"
                                  "Foo.framework/Versions/A/Foo"),
                           "com.example.Foo", "TEAMID1234", "signboot-test",
                           None, fw_info, fw_cr, cert, tmpdir)
        w_cr = z.read("Payload/TestApp.app/PlugIns/Widget.appex/"
                      "_CodeSignature/CodeResources")
        w_info = z.read("Payload/TestApp.app/PlugIns/Widget.appex/Info.plist")
        verify_macho_bytes(z.read("Payload/TestApp.app/PlugIns/"
                                  "Widget.appex/Widget"),
                           TARGET_BUNDLE_ID + ".Widget", "TEAMID1234",
                           "signboot-test", ent, w_info, w_cr, cert, tmpdir)
        verify_macho_bytes(z.read("Payload/TestApp.app/libHelper.dylib"),
                           "libHelper.dylib", "TEAMID1234", "signboot-test",
                           None, None, None, cert, tmpdir)
    # Ky lai IPA da ky: phai dat (dung lai LC_CODE_SIGNATURE cu).
    out2 = os.path.join(tmpdir, "signed2.ipa")
    sign_ipa(out_ipa, prov_path, cert, key, out2)
    with zipfile.ZipFile(out2) as z:
        assert "Payload/TestApp.app/_CodeSignature/CodeResources" in z.namelist()
    return True


# ---------------------------------------------------------------- Tu test (v12)

def _self_test():
    """Test offline: ky Mach-O + FAT + ky lai + CMS detached + ky ca
    IPA gia (can openssl + cryptography). Tra 0 neu dat."""
    import shutil as _shutil
    tmpdir = tempfile.mkdtemp(prefix="sb_signer_test_")
    try:
        assert selftest_signer(tmpdir) is True
        print("sb_signer self-test: Mach-O 0x20400/16KiB + FAT + ky lai + "
              "CMS BlobWrapper/cdhash OK")
        assert selftest_sign_ipa(tmpdir) is True
        print("sb_signer self-test: ky ca IPA (viet ID, CodeResources, "
              "symlink, copy tho) OK")
        return 0
    finally:
        _shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(_self_test())
