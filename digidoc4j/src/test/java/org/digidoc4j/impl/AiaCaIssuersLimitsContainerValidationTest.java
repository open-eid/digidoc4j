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
import eu.europa.esig.dss.model.x509.CertificateToken;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.Container;
import org.digidoc4j.ContainerOpener;
import org.digidoc4j.ContainerValidationResult;
import org.digidoc4j.SignatureProfile;
import org.digidoc4j.test.TestSignatureToken;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.digidoc4j.test.util.TestKeyPairUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Tests that the limits of fetching issuer certificates from AIA hold when a container is validated. The signatures
 * are created with certificates that no trusted certificate has issued, like anyone could create them.
 */
class AiaCaIssuersLimitsContainerValidationTest extends AbstractTest {

  private static final String EC_CURVE_NAME = "secp256r1";

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @Test
  void validate_signingCertificateWithManyCaIssuersUrls_triesOnlyDefaultNumberOfUrls() throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Container container = createNonEmptyContainerByConfiguration();
    signWithCertificateWithCaIssuersUrls(container, wireMock.baseUrl() + "/aia/ca", 40);
    Container reopenedContainer = reopen(container);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = reopenedContainer.validate();

    assertFalse(validationResult.isValid());
    wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ca0.crt")));
    wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ca1.crt")));
    wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ca2.crt")));
    wireMock.verify(exactly(3), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void validate_multipleSignaturesWithManyCaIssuersUrls_triesDefaultNumberOfUrlsForEachSignature() throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    Container container = createNonEmptyContainerByConfiguration();
    signWithCertificateWithCaIssuersUrls(container, wireMock.baseUrl() + "/aia/first/ca", 40);
    signWithCertificateWithCaIssuersUrls(container, wireMock.baseUrl() + "/aia/second/ca", 40);
    Container reopenedContainer = reopen(container);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = reopenedContainer.validate();

    assertFalse(validationResult.isValid());
    wireMock.verify(exactly(3), getRequestedFor(urlPathMatching("/aia/first/.*")));
    wireMock.verify(exactly(3), getRequestedFor(urlPathMatching("/aia/second/.*")));
  }

  @Test
  void validate_issuersOfSigningCertificateServedFromAia_fetchesOnlyDefaultNumberOfIssuersOneAfterAnother() throws Exception {
    AsymmetricCipherKeyPair signerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(
            signerKeyPair, 9, wireMock.baseUrl() + "/aia/ca");
    for (int i = 1; i < chain.size(); ++i) {
      wireMock.stubFor(get(urlPathEqualTo("/aia/ca" + i + ".crt"))
              .willReturn(aResponse().withBody(chain.get(i).getEncoded())));
    }
    Container container = createNonEmptyContainerByConfiguration();
    sign(container, signerKeyPair, chain.get(0));
    Container reopenedContainer = reopen(container);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = reopenedContainer.validate();

    assertFalse(validationResult.isValid());
    for (int i = 1; i <= 5; ++i) {
      wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ca" + i + ".crt")));
    }
    wireMock.verify(exactly(5), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void validate_caIssuersRequestsSlowerThanTotalTimeLimit_stopsRequestsWhenTotalTimeIsExceeded() throws Exception {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404).withFixedDelay(1000)));
    // The delay is a lower bound of the request time, so two requests always use up the limit, and the first request
    // alone uses it up only if it is slower than twice the delay
    configuration.setAiaMaxCaIssuersTotalTime(2000);
    Container container = createNonEmptyContainerByConfiguration();
    signWithCertificateWithCaIssuersUrls(container, wireMock.baseUrl() + "/aia/ca", 3);
    Container reopenedContainer = reopen(container);
    wireMock.resetRequests();

    ContainerValidationResult validationResult = reopenedContainer.validate();

    assertFalse(validationResult.isValid());
    // After the first request the limit is not yet exceeded, after the second one it is
    wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ca0.crt")));
    wireMock.verify(exactly(1), getRequestedFor(urlPathEqualTo("/aia/ca1.crt")));
    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

  private void signWithCertificateWithCaIssuersUrls(Container container, String urlPrefix, int urlCount) {
    AsymmetricCipherKeyPair signerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    AsymmetricCipherKeyPair issuerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    sign(container, signerKeyPair, TestAiaCertificateUtil.createCertificate(
            signerKeyPair, issuerKeyPair, TestAiaCertificateUtil.createCaIssuersUrls(urlPrefix, urlCount)));
  }

  private void sign(Container container, AsymmetricCipherKeyPair signerKeyPair, CertificateToken signingCertificate) {
    createSignatureBy(container, SignatureProfile.B_BES, new TestSignatureToken(
            TestKeyPairUtil.toPrivateKey(signerKeyPair.getPrivate()), signingCertificate.getCertificate()));
  }

  private Container reopen(Container container) throws Exception {
    try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      container.save(out);
      return ContainerOpener.open(new ByteArrayInputStream(out.toByteArray()), configuration);
    }
  }

}
