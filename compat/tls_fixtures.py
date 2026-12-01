import subprocess


def openssl(*arguments):
    subprocess.run(
        ["openssl", *arguments], check=True, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=10,
    )


def certificate_authority(directory):
    certificate = directory / "authority.pem"
    key = directory / "authority-key.pem"
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", key, "-out", certificate, "-subj", "/CN=Oxidepath test CA",
    )
    return certificate, key


def issue_certificate(directory, authority, name, extensions):
    certificate = directory / f"{name}.pem"
    key = directory / f"{name}-key.pem"
    request = directory / f"{name}.csr"
    extension_file = directory / f"{name}.cnf"
    extension_file.write_text(extensions, encoding="ascii")
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
        "-out", request, "-subj", f"/CN={name}",
    )
    openssl(
        "x509", "-req", "-days", "1", "-in", request, "-CA", authority[0],
        "-CAkey", authority[1], "-CAcreateserial", "-extfile", extension_file,
        "-out", certificate,
    )
    return certificate, key
