/* DigiDoc4J library
 *
 * This software is released under either the GNU Library General Public
 * License (see LICENSE.LGPL).
 *
 * Note that the only valid version of the LGPL license as far as this
 * project is concerned is the original GNU Library General Public License
 * Version 2.1, February 1999
 */

package org.digidoc4j.impl;

import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.x509.tsp.KeyEntityTSPSource;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.Container;
import org.digidoc4j.ContainerOpener;
import org.digidoc4j.ContainerValidationResult;
import org.apache.commons.io.IOUtils;
import org.digidoc4j.Signature;
import org.digidoc4j.SignatureProfile;
import org.digidoc4j.test.TestSignatureToken;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.digidoc4j.test.util.TestCertificateUtil;
import org.digidoc4j.test.util.TestKeyPairUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.PrivateKey;
import java.security.Security;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Tests the AIA requests made for timestamps that anyone can add to a signature. Each timestamp starts a new chain of
 * AIA requests, so the limits per certificate and per chain do not bound the AIA requests of a single signature, but
 * the limit of the total time does, as the timestamps of a signature share its AIA source.
 */
class AiaTimestampCaIssuersRequestsTest extends AbstractTest {

  private static final String EC_CURVE_NAME = "secp256r1";
  private static final String XADES_NAMESPACE = "http://uri.etsi.org/01903/v1.3.2#";
  private static final int TIMESTAMP_COUNT = 4;
  private static final String SIGNATURE_ENTRY_NAME = "META-INF/signatures0.xml";

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @Test
  void validate_signatureWithSeveralTimestampsOfUntrustedTsa_eachTimestampStartsNewChainOfAiaRequests() throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Container container = createContainerWithSignatureTimestamps(TIMESTAMP_COUNT);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = container.validate();

    assertFalse(validationResult.isValid());
    for (int t = 0; t < TIMESTAMP_COUNT; ++t) {
      for (int i = 0; i < 3; ++i) {
        wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ts" + t + "/ca" + i + ".crt")));
      }
    }
    wireMock.verify(exactly(3 * TIMESTAMP_COUNT), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void validate_signatureWithSeveralTimestampsOfUntrustedTsa_stopsRequestsOfAllTimestampsWhenTotalTimeIsExceeded()
          throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404).withFixedDelay(1000)));
    // The delay is a lower bound of the request time, so two requests always use up the limit, and the first request
    // alone uses it up only if it is slower than twice the delay
    configuration.setAiaMaxCaIssuersTotalTime(2000);
    Container container = createContainerWithSignatureTimestamps(TIMESTAMP_COUNT);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = container.validate();

    assertFalse(validationResult.isValid());
    // Without the limit, 3 URLs of each timestamp would be requested; the order of the timestamps is up to DSS
    wireMock.verify(exactly(0), getRequestedFor(urlPathMatching("/aia/ts[0-9]+/ca2\\.crt")));
    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

  /**
   * Creates a container with a signature that has the given number of signature timestamps, as described in
   * {@link #addSignatureTimestamps(byte[], int)}, and opens it again with the configuration.
   */
  private Container createContainerWithSignatureTimestamps(int timestampCount) throws Exception {
    AsymmetricCipherKeyPair signerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    // The signing certificate has no CA issuers URLs, so all AIA requests are made for the timestamps
    CertificateToken signingCertificate = TestAiaCertificateUtil.createCertificate(
            signerKeyPair, TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME));
    Container container = createNonEmptyContainerByConfiguration();
    Signature signature = createSignatureBy(container, SignatureProfile.B_BES, new TestSignatureToken(
            TestKeyPairUtil.toPrivateKey(signerKeyPair.getPrivate()), signingCertificate.getCertificate()));
    byte[] signatureWithTimestamps = addSignatureTimestamps(signature.getAdESSignature(), timestampCount);
    // Adding the signature via the API would try to extend it, so the signature is replaced in the saved container
    return reopenWithSignature(container, signatureWithTimestamps);
  }

  /**
   * Adds the given number of signature timestamps to the unsigned properties of the signature, each issued by a
   * different self-made TSA whose certificate has 3 CA issuers URLs. The timestamps do not cover the signature value,
   * which does not matter for fetching the issuers of their certificates.
   */
  private static byte[] addSignatureTimestamps(byte[] signatureXml, int count) throws Exception {
    DocumentBuilderFactory documentBuilderFactory = DocumentBuilderFactory.newInstance();
    documentBuilderFactory.setNamespaceAware(true);
    Document document = documentBuilderFactory.newDocumentBuilder().parse(new ByteArrayInputStream(signatureXml));
    Element qualifyingProperties = (Element) document.getElementsByTagNameNS(XADES_NAMESPACE, "QualifyingProperties").item(0);
    String prefix = qualifyingProperties.getPrefix();
    Element unsignedProperties = document.createElementNS(XADES_NAMESPACE, prefix + ":UnsignedProperties");
    Element unsignedSignatureProperties = document.createElementNS(XADES_NAMESPACE, prefix + ":UnsignedSignatureProperties");
    unsignedProperties.appendChild(unsignedSignatureProperties);
    qualifyingProperties.appendChild(unsignedProperties);
    for (int t = 0; t < count; ++t) {
      Element signatureTimestamp = document.createElementNS(XADES_NAMESPACE, prefix + ":SignatureTimeStamp");
      signatureTimestamp.setAttribute("Id", "TS-" + t);
      Element encapsulatedTimestamp = document.createElementNS(XADES_NAMESPACE, prefix + ":EncapsulatedTimeStamp");
      encapsulatedTimestamp.setTextContent(Base64.getEncoder().encodeToString(
              createTimestamp(wireMock.baseUrl() + "/aia/ts" + t + "/ca")));
      signatureTimestamp.appendChild(encapsulatedTimestamp);
      unsignedSignatureProperties.appendChild(signatureTimestamp);
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document), new StreamResult(out));
    return out.toByteArray();
  }

  private static byte[] createTimestamp(String caIssuersUrlPrefix) throws Exception {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
    AsymmetricCipherKeyPair tsaKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    PrivateKey tsaIssuerPrivateKey = TestKeyPairUtil.toPrivateKey(TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME).getPrivate());
    Instant now = Instant.now();
    AccessDescription[] caIssuersUrls = Arrays.stream(TestAiaCertificateUtil.createCaIssuersUrls(caIssuersUrlPrefix, 3))
            .map(TestCertificateUtil::createCaIssuersUrlAccessDescription)
            .toArray(AccessDescription[]::new);
    CertificateToken tsaCertificate = new CertificateToken(TestCertificateUtil.toX509Certificate(
            TestCertificateUtil.createX509v3CertificateBuilder(
                            new X500Name("CN=AIA test TSA issuer"), null, now.minus(1, ChronoUnit.DAYS),
                            now.plus(1, ChronoUnit.DAYS), new X500Name("CN=AIA test TSA"),
                            TestKeyPairUtil.toPublicKey(tsaKeyPair.getPublic()))
                    .addExtension(TestCertificateUtil.createExtendedKeyUsageExtension(true, KeyPurposeId.id_kp_timeStamping))
                    .addExtension(TestCertificateUtil.createAuthorityInfoAccessExtension(false, caIssuersUrls))
                    .build(TestCertificateUtil.createCertificateSigner(tsaIssuerPrivateKey, "SHA256withECDSA"))));
    KeyEntityTSPSource tspSource = new KeyEntityTSPSource(TestKeyPairUtil.toPrivateKey(tsaKeyPair.getPrivate()),
            tsaCertificate, Collections.singletonList(tsaCertificate));
    tspSource.setEncryptionAlgorithm(EncryptionAlgorithm.ECDSA);
    tspSource.setTsaPolicy("1.2.3.4");
    byte[] digest = DigestAlgorithm.SHA256.getMessageDigest().digest(new byte[] {1});
    return tspSource.getTimeStampResponse(DigestAlgorithm.SHA256, digest).getBytes();
  }

  /**
   * Saves the container with its only signature replaced by the given signature XML and opens it again. The entries
   * are copied as they are (the mimetype entry stays first and uncompressed), except the signature.
   */
  private Container reopenWithSignature(Container container, byte[] signatureXml) throws Exception {
    ByteArrayOutputStream saved = new ByteArrayOutputStream();
    container.save(saved);
    ByteArrayOutputStream replaced = new ByteArrayOutputStream();
    try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(saved.toByteArray()));
         ZipOutputStream out = new ZipOutputStream(replaced)) {
      for (ZipEntry entry; (entry = in.getNextEntry()) != null; ) {
        if (entry.getName().equals(SIGNATURE_ENTRY_NAME)) {
          out.putNextEntry(new ZipEntry(SIGNATURE_ENTRY_NAME));
          out.write(signatureXml);
        } else {
          ZipEntry copy = new ZipEntry(entry);
          // A deflated entry is compressed again, possibly to a different size
          copy.setCompressedSize(-1);
          out.putNextEntry(copy);
          IOUtils.copy(in, out);
        }
        out.closeEntry();
      }
    }
    return ContainerOpener.open(new ByteArrayInputStream(replaced.toByteArray()), configuration);
  }

}
