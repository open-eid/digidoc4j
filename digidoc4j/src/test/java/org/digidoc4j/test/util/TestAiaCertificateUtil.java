/* DigiDoc4J library
 *
 * This software is released under either the GNU Library General Public
 * License (see LICENSE.LGPL).
 *
 * Note that the only valid version of the LGPL license as far as this
 * project is concerned is the original GNU Library General Public License
 * Version 2.1, February 1999
 */

package org.digidoc4j.test.util;

import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.x509.tsp.KeyEntityTSPSource;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Security;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Creates certificates for testing the fetching of issuer certificates from AIA.
 */
public final class TestAiaCertificateUtil {

  private static final String EC_CURVE_NAME = "secp256r1";

  /**
   * Creates the given number of URLs of the form {@code urlPrefix + <index> + ".crt"}, with indices starting from zero.
   */
  public static String[] createCaIssuersUrls(String urlPrefix, int count) {
    String[] urls = new String[count];
    for (int i = 0; i < count; ++i) {
      urls[i] = urlPrefix + i + ".crt";
    }
    return urls;
  }

  /**
   * Creates a self-signed certificate with the given CA issuers URLs in its AIA extension, or without the AIA
   * extension if no URLs are given.
   */
  public static CertificateToken createCertificate(String... caIssuersUrls) {
    AsymmetricCipherKeyPair keyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    return createCertificate(keyPair, keyPair, caIssuersUrls);
  }

  /**
   * Creates a certificate for the given key pair, signed with the given issuer key pair, with the given CA issuers URLs
   * in its AIA extension, or without the AIA extension if no URLs are given.
   */
  public static CertificateToken createCertificate(
          AsymmetricCipherKeyPair keyPair, AsymmetricCipherKeyPair issuerKeyPair, String... caIssuersUrls
  ) {
    return sign(createCertificateBuilder(null, new X500Name("CN=AIA test certificate"), keyPair, caIssuersUrls),
            issuerKeyPair);
  }

  /**
   * Creates a TSP source of a self-made TSA whose certificate has the given CA issuers URLs in its AIA extension and is
   * issued by an issuer that is not available.
   */
  public static KeyEntityTSPSource createTspSource(String... caIssuersUrls) {
    AsymmetricCipherKeyPair tsaKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    JcaX509v3CertificateBuilder certificateBuilder = createCertificateBuilder(
            new X500Name("CN=AIA test TSA issuer"), new X500Name("CN=AIA test TSA"), tsaKeyPair, caIssuersUrls);
    try {
      certificateBuilder.addExtension(
              TestCertificateUtil.createExtendedKeyUsageExtension(true, KeyPurposeId.id_kp_timeStamping));
    } catch (CertIOException e) {
      throw new IllegalStateException("Failed to add extended key usage extension", e);
    }
    CertificateToken tsaCertificate = sign(certificateBuilder, TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME));
    KeyEntityTSPSource tspSource = new KeyEntityTSPSource(TestKeyPairUtil.toPrivateKey(tsaKeyPair.getPrivate()),
            tsaCertificate, Collections.singletonList(tsaCertificate));
    tspSource.setEncryptionAlgorithm(EncryptionAlgorithm.ECDSA);
    tspSource.setTsaPolicy("1.2.3.4");
    return tspSource;
  }

  /**
   * Creates a chain of certificates where each certificate is issued by the next one and the last one is self-signed.
   * Each certificate except the last one has the CA issuers URL {@code urlPrefix + <index of its issuer> + ".crt"}.
   */
  public static List<CertificateToken> createCertificateChain(int length, String urlPrefix) {
    return createCertificateChain(TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME), length, urlPrefix);
  }

  /**
   * Creates a chain of certificates like {@link #createCertificateChain(int, String)}, with the first certificate
   * created for the given key pair.
   */
  public static List<CertificateToken> createCertificateChain(
          AsymmetricCipherKeyPair firstKeyPair, int length, String urlPrefix
  ) {
    List<AsymmetricCipherKeyPair> keyPairs = new ArrayList<>();
    keyPairs.add(firstKeyPair);
    for (int i = 1; i < length; ++i) {
      keyPairs.add(TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME));
    }
    List<CertificateToken> chain = new ArrayList<>();
    for (int i = 0; i < length - 1; ++i) {
      chain.add(createCertificate(keyPairs.get(i), keyPairs.get(i + 1), urlPrefix + (i + 1) + ".crt"));
    }
    chain.add(createCertificate(keyPairs.get(length - 1), keyPairs.get(length - 1)));
    return chain;
  }

  private static JcaX509v3CertificateBuilder createCertificateBuilder(
          X500Name issuer, X500Name subject, AsymmetricCipherKeyPair keyPair, String... caIssuersUrls
  ) {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
    Instant now = Instant.now();
    JcaX509v3CertificateBuilder certificateBuilder = TestCertificateUtil.createX509v3CertificateBuilder(
            issuer, null, now.minus(1, ChronoUnit.DAYS), now.plus(1, ChronoUnit.DAYS),
            subject, TestKeyPairUtil.toPublicKey(keyPair.getPublic()));
    if (caIssuersUrls.length > 0) {
      AccessDescription[] accessDescriptions = Arrays.stream(caIssuersUrls)
              .map(TestCertificateUtil::createCaIssuersUrlAccessDescription)
              .toArray(AccessDescription[]::new);
      try {
        certificateBuilder.addExtension(TestCertificateUtil.createAuthorityInfoAccessExtension(false, accessDescriptions));
      } catch (CertIOException e) {
        throw new IllegalStateException("Failed to add AIA extension", e);
      }
    }
    return certificateBuilder;
  }

  private static CertificateToken sign(JcaX509v3CertificateBuilder certificateBuilder, AsymmetricCipherKeyPair issuerKeyPair) {
    return new CertificateToken(TestCertificateUtil.toX509Certificate(certificateBuilder.build(
            TestCertificateUtil.createCertificateSigner(TestKeyPairUtil.toPrivateKey(issuerKeyPair.getPrivate()), "SHA256withECDSA"))));
  }

  private TestAiaCertificateUtil() {}

}
