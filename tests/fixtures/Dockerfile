# Native multi-architecture image; pin the base so LDAP fixtures remain reproducible.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients openssl
COPY slapd.conf seed.ldif /fixtures/
RUN mkdir -p /var/lib/openldap/openldap-data /fixtures/certs && \
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /fixtures/certs/ca.key -out /fixtures/certs/ca.pem -days 3650 -subj '/CN=LDAP fixture CA' && \
    openssl req -newkey rsa:2048 -nodes -keyout /fixtures/certs/server.key -out /fixtures/certs/server.csr -subj '/CN=localhost' && \
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > /fixtures/certs/server.ext && \
    openssl x509 -req -in /fixtures/certs/server.csr -CA /fixtures/certs/ca.pem -CAkey /fixtures/certs/ca.key -CAcreateserial -out /fixtures/certs/server.pem -days 3650 -extfile /fixtures/certs/server.ext && \
    slapadd -f /fixtures/slapd.conf -l /fixtures/seed.ldif
EXPOSE 1389 1636
CMD ["slapd", "-f", "/fixtures/slapd.conf", "-h", "ldap://0.0.0.0:1389 ldaps://0.0.0.0:1636", "-d", "0"]
