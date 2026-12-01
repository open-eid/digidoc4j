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
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.Container;
import org.digidoc4j.ContainerOpener;
import org.digidoc4j.DataToSign;
import org.digidoc4j.Signature;
import org.digidoc4j.SignatureBuilder;
import org.digidoc4j.SignatureProfile;
import org.digidoc4j.exceptions.DigiDoc4JException;
import org.digidoc4j.impl.asic.AsicContainer;
import org.digidoc4j.test.MockConfigurableDataLoader;
import org.digidoc4j.test.TestSignatureToken;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.digidoc4j.test.util.TestCertificateUtil;
import org.digidoc4j.test.util.TestKeyPairUtil;
import org.digidoc4j.test.util.TestOcspUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.PrivateKey;
import java.security.Security;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.greaterThan;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Each signature gets its own AIA source, and with it its own AIA time budget, in every operation: the CA issuers
 * requests of one signature cannot use up the time budget of another signature, and a retried operation starts with
 * a full time budget.
 */
class AiaSourcePerSignatureTest extends AbstractTest {

  private static final String EC_CURVE_NAME = "secp256r1";
  private static final String SLOW_AIA_PATH = "/aia/slow/";
  private static final String GOOD_AIA_PATH = "/aia/good/";

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  private final AtomicInteger ocspRequestCount = new AtomicInteger();
  private int failingOcspRequestCount;

  @Test
  void extendSignatureProfile_signatureWithSlowAiaServerExtendedFirst_doesNotUseUpAiaTimeOfOtherSignature()
          throws Exception {
    Container container = createContainerWithSlowAiaSignatureAndGoodSignature();

    container.extendSignatureProfile(SignatureProfile.LT);

    assertThat(findAiaRequests(GOOD_AIA_PATH), greaterThan(0));
    Signature goodSignature = container.getSignatures().get(1);
    assertEquals(SignatureProfile.LT, goodSignature.getProfile());
    assertNotNull(goodSignature.getOCSPResponseCreationTime());
  }

  @Test
  void getExtensionValidationErrors_signatureWithSlowAiaServerCheckedFirst_doesNotUseUpAiaTimeOfOtherSignature()
          throws Exception {
    Container container = createContainerWithSlowAiaSignatureAndGoodSignature();

    Map<String, DigiDoc4JException> errors =
            ((AsicContainer) container).getExtensionValidationErrors(SignatureProfile.LT);

    assertThat(findAiaRequests(GOOD_AIA_PATH), greaterThan(0));
    assertFalse(errors.containsKey(container.getSignatures().get(1).getUniqueId()), errors.toString());
  }

  @Test
  void finalize_retriedWithSameDataToSign_startsWithFullAiaTime() throws Exception {
    // A single finalization fetches the issuer twice (when extending to T and to LT), and the time budget allows two
    // requests of 400 ms, but not three or four
    configuration.setAiaMaxCaIssuersTotalTime(600);
    failingOcspRequestCount = 1;
    setUpMockedOcspResponder();
    AsymmetricCipherKeyPair signerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    CertificateToken signingCertificate = createCertificateWithIssuerFromAia(signerKeyPair, 400);
    Container container = createNonEmptyContainerByConfiguration();
    DataToSign dataToSign = SignatureBuilder.aSignature(container)
            .withSigningCertificate(signingCertificate.getCertificate())
            .withSignatureProfile(SignatureProfile.LT)
            .buildDataToSign();
    byte[] signatureValue = new TestSignatureToken(TestKeyPairUtil.toPrivateKey(signerKeyPair.getPrivate()),
            signingCertificate.getCertificate()).sign(dataToSign.getDigestAlgorithm(), dataToSign.getDataToSign());

    assertThrows(Exception.class, () -> dataToSign.finalize(signatureValue));
    wireMock.resetRequests();
    Signature signature = dataToSign.finalize(signatureValue);

    assertThat(findAiaRequests(GOOD_AIA_PATH), greaterThan(0));
    assertEquals(SignatureProfile.LT, signature.getProfile());
    assertNotNull(signature.getOCSPResponseCreationTime());
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

  /**
   * Creates a container with two B_BES signatures. The issuer of the first signature is not known and its 3 CA issuers
   * URLs answer slowly, so that its AIA requests use up the time budget. The issuer of the second signature is
   * fetched from AIA quickly.
   */
  private Container createContainerWithSlowAiaSignatureAndGoodSignature() throws Exception {
    configuration.setAiaMaxCaIssuersTotalTime(1000);
    setUpMockedOcspResponder();
    wireMock.stubFor(get(urlPathMatching(SLOW_AIA_PATH + ".*"))
            .willReturn(aResponse().withStatus(404).withFixedDelay(500)));

    AsymmetricCipherKeyPair slowSignerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    CertificateToken slowCertificate = TestAiaCertificateUtil.createCertificate(slowSignerKeyPair,
            TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME),
            TestAiaCertificateUtil.createCaIssuersUrls(wireMock.baseUrl() + SLOW_AIA_PATH + "ca", 3));
    AsymmetricCipherKeyPair goodSignerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    CertificateToken goodCertificate = createCertificateWithIssuerFromAia(goodSignerKeyPair, 0);

    Container container = createNonEmptyContainerByConfiguration();
    signWithProfileBes(container, slowSignerKeyPair, slowCertificate);
    signWithProfileBes(container, goodSignerKeyPair, goodCertificate);
    Container reopened = reopen(container);
    wireMock.resetRequests();
    return reopened;
  }

  /**
   * Creates a certificate for the given key pair, whose issuer is fetched from AIA with the given delay. The issuer of
   * the issuer is trusted.
   */
  private CertificateToken createCertificateWithIssuerFromAia(AsymmetricCipherKeyPair keyPair, int delayInMillis) {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(
            keyPair, 3, wireMock.baseUrl() + GOOD_AIA_PATH + "ca");
    wireMock.stubFor(get(urlPathEqualTo(GOOD_AIA_PATH + "ca1.crt"))
            .willReturn(aResponse().withBody(chain.get(1).getEncoded()).withFixedDelay(delayInMillis)));
    configuration.getTSL().addTSLCertificate(chain.get(2).getCertificate());
    return chain.get(0);
  }

  private void signWithProfileBes(Container container, AsymmetricCipherKeyPair signerKeyPair,
                                  CertificateToken signingCertificate) {
    createSignatureBy(container, SignatureProfile.B_BES, new TestSignatureToken(
            TestKeyPairUtil.toPrivateKey(signerKeyPair.getPrivate()), signingCertificate.getCertificate()));
  }

  private Container reopen(Container container) throws Exception {
    try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      container.save(out);
      return ContainerOpener.open(new ByteArrayInputStream(out.toByteArray()), configuration);
    }
  }

  private static int findAiaRequests(String path) {
    return wireMock.findAll(getRequestedFor(urlPathMatching(path + ".*"))).size();
  }

  /**
   * Sets up an OCSP responder, trusted by the TSL, that answers GOOD to every request except the first
   * {@link #failingOcspRequestCount} requests, which fail.
   */
  private void setUpMockedOcspResponder() throws Exception {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
    AsymmetricCipherKeyPair issuerKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    AsymmetricCipherKeyPair responderKeyPair = TestKeyPairUtil.generateEcKeyPair(EC_CURVE_NAME);
    PrivateKey issuerPrivateKey = TestKeyPairUtil.toPrivateKey(issuerKeyPair.getPrivate());
    PrivateKey responderPrivateKey = TestKeyPairUtil.toPrivateKey(responderKeyPair.getPrivate());
    ContentSigner certificateSigner = TestCertificateUtil.createCertificateSigner(issuerPrivateKey, "SHA256withECDSA");
    Instant notBefore = Instant.now().minusSeconds(3600L);
    Instant notAfter = notBefore.plusSeconds(7200L);
    X500Name issuerDn = new X500Name("CN=AIA test OCSP responder issuer");

    X509CertificateHolder issuerCert = TestCertificateUtil.createX509v3CertificateBuilder(
                    issuerDn, null, notBefore, notAfter, issuerDn, TestKeyPairUtil.toPublicKey(issuerKeyPair.getPublic()))
            .addExtension(TestCertificateUtil.createKeyUsageExtension(false, KeyUsage.keyCertSign))
            .addExtension(TestCertificateUtil.createIdPkixOcspNocheckExtension(false))
            .build(certificateSigner);
    X509CertificateHolder responderCert = TestCertificateUtil.createX509v3CertificateBuilder(
                    issuerDn, null, notBefore, notAfter, new X500Name("CN=AIA test OCSP responder"),
                    TestKeyPairUtil.toPublicKey(responderKeyPair.getPublic()))
            .addExtension(TestCertificateUtil.createExtendedKeyUsageExtension(false, KeyPurposeId.id_kp_OCSPSigning))
            .addExtension(TestCertificateUtil.createIdPkixOcspNocheckExtension(false))
            .build(certificateSigner);

    configuration.setOcspDataLoaderFactory(() -> new MockConfigurableDataLoader().withPoster((url, content) -> {
      if (ocspRequestCount.incrementAndGet() <= failingOcspRequestCount) {
        throw new IllegalStateException("OCSP request failed");
      }
      OCSPReq ocspReq = TestOcspUtil.parseOcspRequest(content);
      BasicOCSPRespBuilder builder = TestOcspUtil.createBasicOCSPRespBuilder(responderCert);
      Optional.ofNullable(ocspReq.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce))
              .map(Extensions::new)
              .ifPresent(builder::setResponseExtensions);
      for (Req req : ocspReq.getRequestList()) {
        builder.addResponse(req.getCertID(), CertificateStatus.GOOD);
      }
      ContentSigner ocspSigner = TestOcspUtil.createOcspSigner(responderPrivateKey, "SHA256withECDSA");
      BasicOCSPResp basicOCSPResp = TestOcspUtil.buildBasicOCSPResp(builder, ocspSigner, responderCert);
      return TestOcspUtil.getOcspResponseBytes(TestOcspUtil.buildSuccessfulOCSPResp(basicOCSPResp));
    }));
    configuration.getTSL().addTSLCertificate(TestCertificateUtil.toX509Certificate(issuerCert));
    // Extending uses no OCSP source unless one is configured
    configuration.setExtendingOcspSourceFactory(() -> {
      CommonOCSPSource ocspSource = new CommonOCSPSource(configuration);
      ocspSource.setDataLoader(new OcspDataLoaderFactory(configuration).create());
      return ocspSource;
    });
  }

}
