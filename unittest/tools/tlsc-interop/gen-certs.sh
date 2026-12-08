#!/bin/bash
# Generates every CA, certificate and key the TLS client interop set uses into directory $1,
# fresh for each run (valid 30 days; nothing is kept in the repository).
#   Server side : ca (P-256 CA), rsaca (RSA-2048 CA); leaves for localhost: leaf (P-256),
#                 p384leaf, edleaf (Ed25519), rsaleaf (RSA-2048), rsa4kleaf (RSA-4096).
#   Client side : cca (P-256 CA); clientAuth leaves p256, p384, ed (Ed25519, ECDSA-signed),
#                 rsa2k, rsa4k; cint (intermediate CA) and p256int, with p256chain.pem
#                 (leaf then intermediate).
#   Refused      : v1leaf (X.509 v1), nosanleaf (v3, no subjectAltName).
#   ML-DSA       : for n in 44 65 87: mlca<n> (CA), ml<n>leaf (localhost), mlcca<n> (client CA),
#                 ml<n> (client leaf; its key file holds the seed only); mlint<n> (intermediate
#                 CA) and ml<n>int (localhost) with ml<n>chain.pem (leaf then intermediate).
#                 ml87int2 / ml87long (a second intermediate; ml87longchain.pem is the leaf and
#                 both, ml87longints.pem the two). ml65exp / ml65both: the ml65 client key as the expanded key and as
#                 both forms (RFC 9881 6). Client chain: mlcint65, ml65cint, ml65cchain.pem.
#                 Mixed: ml65p256 (ML-DSA-65 leaf under ca), p256ml65 (P-256 leaf under
#                 mlca65), ml65rsa (ML-DSA-65 leaf under rsaca).
set -e
D=$1; mkdir -p "$D"; cd "$D"
cat > ca.ext <<X
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
X
cat > srv.ext <<X
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
X
cat > cli.ext <<X
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
X
cat > int.ext <<X
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
X
key(){ # name type
  case $2 in
    p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $1.key ;;
    p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out $1.key ;;
    ed)   openssl genpkey -algorithm ED25519 -out $1.key ;;
    rsa2k) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $1.key ;;
    rsa4k) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out $1.key ;;
    ml44|ml65|ml87) openssl genpkey -algorithm ML-DSA-${2#ml} -out $1.key ;;
    ml44seed|ml65seed|ml87seed)
      t=${2#ml}; openssl genpkey -algorithm ML-DSA-${t%seed} -provparam ml-dsa.output_formats=seed-only \
          -out $1.key ;;
  esac 2>/dev/null; }
ca(){ # name type cn
  key $1 $2
  openssl req -new -x509 -key $1.key -subj "/CN=$3" -days 30 -sha256 -extensions v3 \
      -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\n'; cat ca.ext) -out $1.pem; }
leaf(){ # name type cn issuer ext
  key $1 $2
  openssl req -new -key $1.key -subj "/CN=$3" -out $1.csr
  openssl x509 -req -in $1.csr -CA $4.pem -CAkey $4.key -CAcreateserial -days 30 -sha256 \
      -extfile $5 -out $1.pem 2>/dev/null; }
ca ca p256 ssf-interop-ca
ca rsaca rsa2k ssf-interop-rsa-ca
leaf leaf p256 localhost ca srv.ext
leaf p384leaf p384 localhost ca srv.ext
leaf edleaf ed localhost ca srv.ext
leaf rsaleaf rsa2k localhost rsaca srv.ext
leaf rsa4kleaf rsa4k localhost rsaca srv.ext
ca cca p256 ssf-interop-client-ca
leaf p256 p256 ssf-interop-client-p256 cca cli.ext
leaf p384 p384 ssf-interop-client-p384 cca cli.ext
leaf ed ed ssf-interop-client-ed25519 cca cli.ext
leaf rsa2k rsa2k ssf-interop-client-rsa2k cca cli.ext
leaf rsa4k rsa4k ssf-interop-client-rsa4k cca cli.ext
leaf cint p256 ssf-interop-client-int cca int.ext
leaf p256int p256 ssf-interop-client-p256int cint cli.ext
cat p256int.pem cint.pem > p256chain.pem; cp p256int.key p256chain.key
# Server certificates the client must refuse: X.509 v1 (no extensions), and v3 without a
# subjectAltName (the host only in the Common Name)
key v1leaf p256
openssl req -x509 -x509v1 -key v1leaf.key -subj "/CN=localhost" -CA ca.pem -CAkey ca.key -days 30 \
    -sha256 -out v1leaf.pem 2>/dev/null
sed '/^subjectAltName/d' srv.ext > nosan.ext
leaf nosanleaf p256 localhost ca nosan.ext
# ML-DSA (FIPS 204; wip/mldsa_plan.txt 16): certificates signed by an ML-DSA key take no digest
# option
mlca(){ # name type cn
  key $1 $2
  openssl req -new -x509 -key $1.key -subj "/CN=$3" -days 30 -extensions v3 \
      -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\n'; cat ca.ext) -out $1.pem; }
mlleaf(){ # name type cn issuer ext
  key $1 $2
  openssl req -new -key $1.key -subj "/CN=$3" -out $1.csr
  openssl x509 -req -in $1.csr -CA $4.pem -CAkey $4.key -CAcreateserial -days 30 \
      -extfile $5 -out $1.pem 2>/dev/null; }
for n in 44 65 87; do
  mlca mlca$n ml$n ssf-interop-mldsa$n-ca
  mlleaf ml${n}leaf ml$n localhost mlca$n srv.ext
  mlca mlcca$n ml$n ssf-interop-mldsa$n-client-ca
  mlleaf ml$n ml${n}seed ssf-interop-client-mldsa$n mlcca$n cli.ext
  mlleaf mlint$n ml$n ssf-interop-mldsa$n-int mlca$n int.ext
  mlleaf ml${n}int ml$n localhost mlint$n srv.ext
  cat ml${n}int.pem mlint$n.pem > ml${n}chain.pem; cp ml${n}int.key ml${n}chain.key
done
# A second intermediate for ML-DSA-87: a Certificate message of about 22 KB
sed 's/pathlen:0/pathlen:1/' int.ext > int1.ext
mlleaf mlint87a ml87 ssf-interop-mldsa87-int-a mlca87 int1.ext
mlleaf ml87int2 ml87 ssf-interop-mldsa87-int-b mlint87a int.ext
mlleaf ml87long ml87 localhost ml87int2 srv.ext
cat ml87int2.pem mlint87a.pem > ml87longints.pem
cat ml87long.pem ml87longints.pem > ml87longchain.pem; cp ml87long.key ml87longchain.key
# The ML-DSA-65 client key in the other two private key forms, under the same certificate
openssl pkey -in ml65.key -provparam ml-dsa.output_formats=priv-only -out ml65exp.key
openssl pkey -in ml65.key -provparam ml-dsa.output_formats=seed-priv -out ml65both.key
cp ml65.pem ml65exp.pem; cp ml65.pem ml65both.pem
mlleaf mlcint65 ml65 ssf-interop-mldsa65-client-int mlcca65 int.ext
mlleaf ml65cint ml65seed ssf-interop-client-mldsa65int mlcint65 cli.ext
cat ml65cint.pem mlcint65.pem > ml65cchain.pem; cp ml65cint.key ml65cchain.key
# Mixed chains
leaf ml65p256 ml65 localhost ca srv.ext
mlleaf p256ml65 p256 localhost mlca65 srv.ext
leaf ml65rsa ml65 localhost rsaca srv.ext
rm -f *.csr *.srl
