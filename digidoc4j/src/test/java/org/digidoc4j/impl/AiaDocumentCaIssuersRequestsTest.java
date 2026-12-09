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
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.Container;
import org.digidoc4j.ContainerBuilder;
import org.digidoc4j.ContainerOpener;
import org.digidoc4j.ContainerValidationResult;
import org.digidoc4j.DigestAlgorithm;
import org.digidoc4j.Timestamp;
import org.digidoc4j.TimestampBuilder;
import org.digidoc4j.impl.pades.PadesContainer;
import org.digidoc4j.test.TestSignatureToken;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.digidoc4j.test.util.TestKeyPairUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Path;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Tests the AIA requests made when validating a PDF document with several signatures and an ASiC-S container with
 * several timestamps. In both cases, one AIA source is created per document, so the limits apply to the document as
 * a whole: the limit per certificate applies to each certificate, and the limit of the total time is shared by all the
 * signatures or timestamps of the document.
 */
class AiaDocumentCaIssuersRequestsTest extends AbstractTest {

  private static final String EC_CURVE_NAME = "secp256r1";
  private static final int SIGNATURE_COUNT = 4;
  private static final int TIMESTAMP_COUNT = 4;
  // One more than the default limit of CA issuers URLs per certificate
  private static final int CA_ISSUERS_URL_COUNT = 4;

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @Test
  void validatePdf_severalSignaturesWithManyCaIssuersUrls_triesOnlyDefaultNumberOfUrlsForEachSignature() throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Path pdf = createPdfWithSignatures(SIGNATURE_COUNT);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = new PadesContainer(configuration, pdf.toString()).validate();

    assertFalse(validationResult.isValid());
    verifyFirstThreeUrlsRequestedOnceForEach("sig", SIGNATURE_COUNT);
  }

  @Test
  void validatePdf_severalSignaturesWithSlowAiaServer_stopsRequestsOfAllSignaturesWhenTotalTimeIsExceeded()
          throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Path pdf = createPdfWithSignatures(SIGNATURE_COUNT);
    stubSlowAiaResponses();
    configuration.setAiaMaxCaIssuersTotalTime(2000);

    ContainerValidationResult validationResult = new PadesContainer(configuration, pdf.toString()).validate();

    assertFalse(validationResult.isValid());
    // The signatures of a PDF document share one AIA source, so the limit of the total time applies to the document
    // as a whole: 2 requests in total, not 2 per signature
    wireMock.verify(exactly(0), getRequestedFor(urlPathMatching("/aia/sig[0-9]+/ca2\\.crt")));
    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void validateAsics_severalTimestampsWithManyCaIssuersUrls_triesOnlyDefaultNumberOfUrlsForEachTimestamp()
          throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Container container = createAsicsWithTimestamps(TIMESTAMP_COUNT);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = container.validate();

    assertFalse(validationResult.isValid());
    verifyFirstThreeUrlsRequestedOnceForEach("ts", TIMESTAMP_COUNT);
  }

  @Test
  void validateAsics_severalTimestampsWithSlowAiaServer_stopsRequestsOfAllTimestampsWhenTotalTimeIsExceeded()
          throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Container container = createAsicsWithTimestamps(TIMESTAMP_COUNT);
    stubSlowAiaResponses();
    configuration.setAiaMaxCaIssuersTotalTime(2000);

    ContainerValidationResult validationResult = container.validate();

    assertFalse(validationResult.isValid());
    // The timestamps of an ASiC-S container share one AIA source, so the limit of the total time applies to the
    // container as a whole: 2 requests in total, not 2 per timestamp
    wireMock.verify(exactly(0), getRequestedFor(urlPathMatching("/aia/ts[0-9]+/ca2\\.crt")));
    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

  /**
   * Replaces the responses with slow ones and forgets the requests made so far. The documents are created with fast
   * responses, so that creating them does not take long.
   */
  private static void stubSlowAiaResponses() {
    wireMock.resetAll();
    // The delay is a lower bound of the request time, so two requests always use up the limit of 2 s, and the first
    // request alone uses it up only if it is slower than twice the delay
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404).withFixedDelay(1000)));
  }

  private static void verifyFirstThreeUrlsRequestedOnceForEach(String pathPrefix, int count) {
    for (int n = 0; n < count; ++n) {
      for (int i = 0; i < 3; ++i) {
        wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/" + pathPrefix + n + "/ca" + i + ".crt")));
      }
      wireMock.verify(exactly(0), getRequestedFor(urlPathEqualTo("/aia/" + pathPrefix + n + "/ca3.crt")));
    }
    wireMock.verify(exactly(3 * count), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  /**
   * Creates a PDF document with the given number of signatures, each by a different signer whose certificate has
   * {@link #CA_ISSUERS_URL_COUNT} CA issuers URLs ({@code /aia/sig<n>/ca<i>.crt}) and is issued by an issuer that is
   * not available.
   */
  private Path createPdfWithSignatures(int count) throws IOException {
    PAdESService service = new PAdESService(new CommonCertificateVerifier());
    DSSDocument document = new FileDocument("src/test/resources/testFiles/helper-files/sample_file.pdf");
    for (int n = 0; n < count; ++n) {
      AsymmetricCipherKeyPair signerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
      CertificateToken signerCertificate = TestAiaCertificateUtil.createCertificate(
              signerKeyPair, TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME),
              TestAiaCertificateUtil.createCaIssuersUrls(
                      wireMock.baseUrl() + "/aia/sig" + n + "/ca", CA_ISSUERS_URL_COUNT));
      PAdESSignatureParameters parameters = new PAdESSignatureParameters();
      parameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
      parameters.setDigestAlgorithm(eu.europa.esig.dss.enumerations.DigestAlgorithm.SHA256);
      parameters.setSigningCertificate(signerCertificate);
      ToBeSigned dataToSign = service.getDataToSign(document, parameters);
      byte[] signatureValue = new TestSignatureToken(TestKeyPairUtil.toPrivateKey(signerKeyPair.getPrivate()),
              signerCertificate.getCertificate()).sign(DigestAlgorithm.SHA256, dataToSign.getBytes());
      document = service.signDocument(document, parameters,
              new SignatureValue(SignatureAlgorithm.ECDSA_SHA256, signatureValue));
    }
    Path pdf = testFolder.resolve("signed-" + count + "-times.pdf");
    document.save(pdf.toString());
    return pdf;
  }

  /**
   * Creates an ASiC-S container with the given number of timestamps, each by a different self-made TSA whose
   * certificate has {@link #CA_ISSUERS_URL_COUNT} CA issuers URLs ({@code /aia/ts<n>/ca<i>.crt}), and opens it again
   * with the configuration.
   */
  private Container createAsicsWithTimestamps(int count) throws Exception {
    Container container = ContainerBuilder.aContainer(Container.DocumentType.ASICS).withConfiguration(configuration)
            .withDataFile(createTemporaryFileBy("TOP SECRET").getPath(), "text/plain").build();
    for (int n = 0; n < count; ++n) {
      String[] caIssuersUrls = TestAiaCertificateUtil.createCaIssuersUrls(
              wireMock.baseUrl() + "/aia/ts" + n + "/ca", CA_ISSUERS_URL_COUNT);
      configuration.setArchiveTspSourceFactory(() -> TestAiaCertificateUtil.createTspSource(caIssuersUrls));
      Timestamp timestamp = TimestampBuilder.aTimestamp(container).invokeTimestamping();
      container.addTimestamp(timestamp);
    }
    ByteArrayOutputStream saved = new ByteArrayOutputStream();
    container.save(saved);
    return ContainerOpener.open(new ByteArrayInputStream(saved.toByteArray()), configuration);
  }

}
