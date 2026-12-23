"""Synthetic values. Tokens are assembled at runtime so secret scanners stay meaningful."""

ALNUM = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"

CPF = "529.982.247-25"
CPF_BARE = "11144477735"
CNPJ = "11.222.333/0001-81"
CNPJ_ALNUM = "12.ABC.345/01DE-35"
CARD = "4111 1111 1111 1111"
EMAIL = "jane.doe@example.com"

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB = "ghp_" + ALNUM[:36]
GITHUB_FINE = "github_pat_" + ALNUM[:22] + "_" + ALNUM
LLM_KEY = "sk-" + "ant-" + "api03-" + ALNUM
LLM_PROJECT_KEY = "sk-" + "proj-" + ALNUM
LEGACY_KEY = "sk-" + ALNUM
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0In0", ALNUM))
PRIVATE_KEY = "\n".join(
    (
        "-----BEGIN RSA " + "PRIVATE KEY-----",
        ALNUM + ALNUM[:24],
        ALNUM[:30] + "==",
        "-----END RSA " + "PRIVATE KEY-----",
    )
)
DB_URL = "postgresql://" + "app:s3cr3t@10.1.2.3:5432/main"
