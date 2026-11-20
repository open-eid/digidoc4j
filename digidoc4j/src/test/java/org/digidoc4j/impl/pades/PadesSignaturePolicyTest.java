/* DigiDoc4J library
 *
 * This software is released under either the GNU Library General Public
 * License (see LICENSE.LGPL).
 *
 * Note that the only valid version of the LGPL license as far as this
 * project is concerned is the original GNU Library General Public License
 * Version 2.1, February 1999
 */

package org.digidoc4j.impl.pades;

import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.pades.validation.PDFDocumentValidator;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.client.http.NativeHTTPDataLoader;
import eu.europa.esig.dss.spi.policy.SignaturePolicyProvider;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.DigestAlgorithm;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.ok;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;

class PadesSignaturePolicyTest extends AbstractTest {

  private static final String POLICY_PATH = "/signature-policy.pdf";
  private static final byte[] POLICY_CONTENT = "signature policy".getBytes(StandardCharsets.UTF_8);

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @Test
  void validate_WhenSignatureContainsPolicyUrl_PolicyIsNotFetched() throws IOException {
    wireMock.stubFor(get(POLICY_PATH).willReturn(ok().withBody(POLICY_CONTENT)));
    Path signedPdf = createPadesSignatureWithPolicy(wireMock.url(POLICY_PATH));

    // Sanity check: the signature policy is fetched if a signature policy provider with a data loader is used
    PDFDocumentValidator onlineValidator = new PDFDocumentValidator(new FileDocument(signedPdf.toFile()));
    onlineValidator.setCertificateVerifier(new CommonCertificateVerifier());
    SignaturePolicyProvider onlineSignaturePolicyProvider = new SignaturePolicyProvider();
    onlineSignaturePolicyProvider.setDataLoader(new NativeHTTPDataLoader());
    onlineValidator.setSignaturePolicyProvider(onlineSignaturePolicyProvider);
    onlineValidator.validateDocument();
    wireMock.verify(1, getRequestedFor(urlEqualTo(POLICY_PATH)));
    wireMock.resetRequests();

    new PadesContainer(configuration, signedPdf.toString()).validate();

    wireMock.verify(0, getRequestedFor(urlEqualTo(POLICY_PATH)));
  }

  @Test
  void dssValidator_WhenNoSignaturePolicyProviderSet_PolicyIsNotFetched() throws IOException {
    // Canary for a DSS default behaviour change, not a check of DD4J itself: DD4J sets its own offline signature policy
    // provider (see validate_WhenSignatureContainsPolicyUrl_PolicyIsNotFetched). Should this test start failing after
    // a DSS upgrade, DSS has started to create a default online signature policy provider when none is configured,
    // so check that no other DSS validator used by DD4J relies on the DSS default.
    wireMock.stubFor(get(POLICY_PATH).willReturn(ok().withBody(POLICY_CONTENT)));
    Path signedPdf = createPadesSignatureWithPolicy(wireMock.url(POLICY_PATH));

    PDFDocumentValidator validator = new PDFDocumentValidator(new FileDocument(signedPdf.toFile()));
    validator.setCertificateVerifier(new CommonCertificateVerifier());
    validator.validateDocument();

    wireMock.verify(0, getRequestedFor(urlEqualTo(POLICY_PATH)));
  }

  private Path createPadesSignatureWithPolicy(String policyUrl) throws IOException {
    Policy policy = new Policy();
    policy.setId("1.2.3.4.5");
    policy.setSpuri(policyUrl);
    policy.setDigestAlgorithm(eu.europa.esig.dss.enumerations.DigestAlgorithm.SHA256);
    policy.setDigestValue(DSSUtils.digest(eu.europa.esig.dss.enumerations.DigestAlgorithm.SHA256, POLICY_CONTENT));

    PAdESSignatureParameters parameters = new PAdESSignatureParameters();
    parameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
    parameters.setDigestAlgorithm(eu.europa.esig.dss.enumerations.DigestAlgorithm.SHA256);
    parameters.setSigningCertificate(new CertificateToken(pkcs12SignatureToken.getCertificate()));
    parameters.bLevel().setSignaturePolicy(policy);

    DSSDocument document = new FileDocument("src/test/resources/testFiles/helper-files/sample_file.pdf");
    PAdESService service = new PAdESService(new CommonCertificateVerifier());
    ToBeSigned dataToSign = service.getDataToSign(document, parameters);
    byte[] signatureBytes = pkcs12SignatureToken.sign(DigestAlgorithm.SHA256, dataToSign.getBytes());
    SignatureValue signatureValue = new SignatureValue(SignatureAlgorithm.RSA_SHA256, signatureBytes);
    DSSDocument signedDocument = service.signDocument(document, parameters, signatureValue);

    Path signedPdf = testFolder.resolve("signed-with-policy.pdf");
    signedDocument.save(signedPdf.toString());
    return signedPdf;
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

}
