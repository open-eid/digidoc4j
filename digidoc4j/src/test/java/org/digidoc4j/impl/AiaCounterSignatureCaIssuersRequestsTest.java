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
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.xades.signature.XAdESCounterSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import org.apache.commons.io.IOUtils;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.Container;
import org.digidoc4j.ContainerOpener;
import org.digidoc4j.ContainerValidationResult;
import org.digidoc4j.DigestAlgorithm;
import org.digidoc4j.Signature;
import org.digidoc4j.SignatureProfile;
import org.digidoc4j.test.TestSignatureToken;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.digidoc4j.test.util.TestKeyPairUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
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
 * Tests the AIA requests made for counter-signatures that anyone can add to a signature. Each counter-signature starts
 * a new chain of AIA requests, so the limits per certificate and per chain do not bound the AIA requests of a single
 * signature, but the limit of the total time does, as the counter-signatures of a signature share its AIA source.
 */
class AiaCounterSignatureCaIssuersRequestsTest extends AbstractTest {

  private static final String EC_CURVE_NAME = "secp256r1";
  private static final int COUNTER_SIGNATURE_COUNT = 4;
  private static final String SIGNATURE_ENTRY_NAME = "META-INF/signatures0.xml";

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @Test
  void validate_signatureWithSeveralCounterSignatures_eachCounterSignatureStartsNewChainOfAiaRequests() throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Container container = createContainerWithCounterSignatures(COUNTER_SIGNATURE_COUNT);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = container.validate();

    assertFalse(validationResult.isValid());
    for (int c = 0; c < COUNTER_SIGNATURE_COUNT; ++c) {
      for (int i = 0; i < 3; ++i) {
        wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/cs" + c + "/ca" + i + ".crt")));
      }
    }
    wireMock.verify(exactly(3 * COUNTER_SIGNATURE_COUNT), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void validate_signatureWithSeveralCounterSignatures_stopsRequestsOfAllCounterSignaturesWhenTotalTimeIsExceeded()
          throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404).withFixedDelay(1000)));
    // The delay is a lower bound of the request time, so two requests always use up the limit, and the first request
    // alone uses it up only if it is slower than twice the delay
    configuration.setAiaMaxCaIssuersTotalTime(2000);
    Container container = createContainerWithCounterSignatures(COUNTER_SIGNATURE_COUNT);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = container.validate();

    assertFalse(validationResult.isValid());
    // Without the limit, 3 URLs of each counter-signature would be requested; the order is up to DSS
    wireMock.verify(exactly(0), getRequestedFor(urlPathMatching("/aia/cs[0-9]+/ca2\\.crt")));
    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

  /**
   * Creates a container with a signature that has the given number of counter-signatures, as described in
   * {@link #addCounterSignatures(byte[], String, int)}, and opens it again with the configuration.
   */
  private Container createContainerWithCounterSignatures(int counterSignatureCount) throws Exception {
    AsymmetricCipherKeyPair signerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    // The signing certificate has no CA issuers URLs, so all AIA requests are made for the counter-signatures
    CertificateToken signingCertificate = TestAiaCertificateUtil.createCertificate(
            signerKeyPair, TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME));
    Container container = createNonEmptyContainerByConfiguration();
    Signature signature = createSignatureBy(container, SignatureProfile.B_BES, new TestSignatureToken(
            TestKeyPairUtil.toPrivateKey(signerKeyPair.getPrivate()), signingCertificate.getCertificate()));
    byte[] signatureWithCounterSignatures = addCounterSignatures(
            signature.getAdESSignature(), signature.getId(), counterSignatureCount);
    // Adding the signature via the API would try to extend it, so the signature is replaced in the saved container
    return reopenWithSignature(container, signatureWithCounterSignatures);
  }

  /**
   * Adds the given number of counter-signatures to the signature with the given ID, each by a different signer whose
   * certificate has 3 CA issuers URLs and is issued by an issuer that is not available.
   */
  private static byte[] addCounterSignatures(byte[] signatureXml, String signatureId, int count) {
    XAdESService service = new XAdESService(new CommonCertificateVerifier());
    DSSDocument document = new InMemoryDocument(signatureXml);
    for (int c = 0; c < count; ++c) {
      AsymmetricCipherKeyPair counterSignerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
      CertificateToken counterSignerCertificate = TestAiaCertificateUtil.createCertificate(
              counterSignerKeyPair, TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME),
              TestAiaCertificateUtil.createCaIssuersUrls(wireMock.baseUrl() + "/aia/cs" + c + "/ca", 3));
      XAdESCounterSignatureParameters parameters = new XAdESCounterSignatureParameters();
      parameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
      parameters.setDigestAlgorithm(eu.europa.esig.dss.enumerations.DigestAlgorithm.SHA256);
      parameters.setSigningCertificate(counterSignerCertificate);
      parameters.setSignatureIdToCounterSign(signatureId);
      ToBeSigned dataToSign = service.getDataToBeCounterSigned(document, parameters);
      byte[] signatureValue = new TestSignatureToken(TestKeyPairUtil.toPrivateKey(counterSignerKeyPair.getPrivate()),
              counterSignerCertificate.getCertificate()).sign(DigestAlgorithm.SHA256, dataToSign.getBytes());
      document = service.counterSignSignature(document, parameters,
              new SignatureValue(SignatureAlgorithm.ECDSA_SHA256, signatureValue));
    }
    try {
      return IOUtils.toByteArray(document.openStream());
    } catch (IOException e) {
      throw new IllegalStateException("Failed to read counter-signed signature", e);
    }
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
