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

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.validation.SignatureValidationContext;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.aia.AIASource;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.digidoc4j.test.util.TestKeyPairUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaIssuersChainLengthLimitingAiaSourceTest {

  private final Logger logger = (Logger) LoggerFactory.getLogger(CaIssuersChainLengthLimitingAiaSource.class);
  private final ListAppender<ILoggingEvent> logAppender = new ListAppender<>();
  private final AIASource wrappedAiaSource = Mockito.mock(AIASource.class);

  @BeforeEach
  void setUpLogging() {
    logAppender.start();
    logger.addAppender(logAppender);
  }

  @AfterEach
  void tearDownLogging() {
    logger.detachAppender(logAppender);
    logger.setLevel(null);
  }

  @Test
  void getCertificatesByAIA_chainLongerThanLimit_stopsFetchingAtLimitAndLogsWarning() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(5, "http://aia.test/ca");
    mockIssuersOfChain(chain);
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 2);

    assertEquals(Collections.singleton(chain.get(1)), aiaSource.getCertificatesByAIA(chain.get(0)));
    assertEquals(Collections.singleton(chain.get(2)), aiaSource.getCertificatesByAIA(chain.get(1)));
    assertTrue(aiaSource.getCertificatesByAIA(chain.get(2)).isEmpty());

    Mockito.verify(wrappedAiaSource).getCertificatesByAIA(chain.get(0));
    Mockito.verify(wrappedAiaSource).getCertificatesByAIA(chain.get(1));
    Mockito.verifyNoMoreInteractions(wrappedAiaSource);
    assertEquals(1, logAppender.list.size());
    ILoggingEvent warning = logAppender.list.get(0);
    assertEquals(Level.WARN, warning.getLevel());
    assertEquals("Issuer of the certificate with DSS ID <" + chain.get(2).getDSSIdAsString() + "> will not be fetched" +
            " from AIA: the limit of 2 issuer certificates fetched one after another has been reached",
            warning.getFormattedMessage());
  }

  @Test
  void getCertificatesByAIA_chainNotLongerThanLimit_fetchesAllIssuersWithoutWarning() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(4, "http://aia.test/ca");
    mockIssuersOfChain(chain);
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 3);

    assertEquals(Collections.singleton(chain.get(1)), aiaSource.getCertificatesByAIA(chain.get(0)));
    assertEquals(Collections.singleton(chain.get(2)), aiaSource.getCertificatesByAIA(chain.get(1)));
    assertEquals(Collections.singleton(chain.get(3)), aiaSource.getCertificatesByAIA(chain.get(2)));

    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_zeroLimit_fetchesAllIssuersWithoutWarning() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(8, "http://aia.test/ca");
    mockIssuersOfChain(chain);
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 0);

    for (int i = 0; i < chain.size() - 1; ++i) {
      assertEquals(Collections.singleton(chain.get(i + 1)), aiaSource.getCertificatesByAIA(chain.get(i)));
    }

    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_certificateNotFetchedFromAia_startsNewChain() {
    List<CertificateToken> firstChain = TestAiaCertificateUtil.createCertificateChain(3, "http://aia.test/a");
    List<CertificateToken> secondChain = TestAiaCertificateUtil.createCertificateChain(3, "http://aia.test/b");
    mockIssuersOfChain(firstChain);
    mockIssuersOfChain(secondChain);
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 1);

    assertEquals(Collections.singleton(firstChain.get(1)), aiaSource.getCertificatesByAIA(firstChain.get(0)));
    assertTrue(aiaSource.getCertificatesByAIA(firstChain.get(1)).isEmpty());
    assertEquals(Collections.singleton(secondChain.get(1)), aiaSource.getCertificatesByAIA(secondChain.get(0)));
    assertTrue(aiaSource.getCertificatesByAIA(secondChain.get(1)).isEmpty());

    assertEquals(2, logAppender.list.size());
  }

  @Test
  void getCertificatesByAIA_fetchedCertificateIsNotIssuerOfTheCertificate_isNotReturnedAndDoesNotContinueTheChain() {
    CertificateToken certificate = TestAiaCertificateUtil.createCertificate();
    List<CertificateToken> unrelatedChain = TestAiaCertificateUtil.createCertificateChain(2, "http://aia.test/ca");
    Mockito.doReturn(Collections.singleton(unrelatedChain.get(0))).when(wrappedAiaSource).getCertificatesByAIA(certificate);
    mockIssuersOfChain(unrelatedChain);
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 1);

    assertTrue(aiaSource.getCertificatesByAIA(certificate).isEmpty());
    assertEquals(Collections.singleton(unrelatedChain.get(1)), aiaSource.getCertificatesByAIA(unrelatedChain.get(0)));

    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_responseContainsIssuerOfIssuer_returnsOnlyIssuerOfTheCertificate() {
    logger.setLevel(Level.DEBUG);
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(3, "http://aia.test/ca");
    Mockito.doReturn(new LinkedHashSet<>(Arrays.asList(chain.get(2), chain.get(1))))
            .when(wrappedAiaSource).getCertificatesByAIA(chain.get(0));
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 2);

    assertEquals(Collections.singleton(chain.get(1)), aiaSource.getCertificatesByAIA(chain.get(0)));

    assertEquals(1, logAppender.list.size());
    ILoggingEvent ignored = logAppender.list.get(0);
    assertEquals(Level.DEBUG, ignored.getLevel());
    assertEquals("Certificate with DSS ID <" + chain.get(2).getDSSIdAsString() + "> from AIA response is ignored:"
            + " it has not signed the certificate with DSS ID <" + chain.get(0).getDSSIdAsString() + ">",
            ignored.getFormattedMessage());
  }

  @Test
  void getCertificatesByAIA_dssBuildsChainFromResponsesWithSeveralCertificates_stopsFetchingAtLimit() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(12, "http://aia.test/ca");
    for (int i = 0; i < chain.size() - 1; ++i) {
      // Each response also contains a later certificate of the chain, which DSS could use without asking AIA
      Mockito.doReturn(i + 3 < chain.size()
              ? new LinkedHashSet<>(Arrays.asList(chain.get(i + 3), chain.get(i + 1)))
              : Collections.singleton(chain.get(i + 1))
      ).when(wrappedAiaSource).getCertificatesByAIA(chain.get(i));
    }

    validateWithDss(new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 2), chain.get(0), null);

    Mockito.verify(wrappedAiaSource).getCertificatesByAIA(chain.get(0));
    Mockito.verify(wrappedAiaSource).getCertificatesByAIA(chain.get(1));
    Mockito.verifyNoMoreInteractions(wrappedAiaSource);
  }

  @Test
  void getCertificatesByAIA_dssBuildsChainToTrustAnchor_reachesAnchorOnlyWithinLimit() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(12, "http://aia.test/ca");
    mockIssuersOfChain(chain);

    // Five issuers c1 ... c5 are fetched from AIA, the trust anchor c6 is the issuer of the last one
    assertTrue(validateWithDss(new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 5), chain.get(0), chain.get(6))
            .contains(chain.get(6)));
    // Reaching the trust anchor c7 would require fetching a sixth issuer c6
    assertFalse(validateWithDss(new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 5), chain.get(0), chain.get(7))
            .contains(chain.get(7)));
  }

  @Test
  void getCertificatesByAIA_issuerFetchedViaChainsOfDifferentLength_shortestChainCounts() {
    AsymmetricCipherKeyPair issuerKeyPair = TestKeyPairUtil.generateEcKeyPair("secp256r1");
    AsymmetricCipherKeyPair intermediateKeyPair = TestKeyPairUtil.generateEcKeyPair("secp256r1");
    AsymmetricCipherKeyPair rootKeyPair = TestKeyPairUtil.generateEcKeyPair("secp256r1");
    CertificateToken root = TestAiaCertificateUtil.createCertificate(rootKeyPair, rootKeyPair);
    CertificateToken issuer = TestAiaCertificateUtil.createCertificate(issuerKeyPair, rootKeyPair);
    CertificateToken intermediate = TestAiaCertificateUtil.createCertificate(intermediateKeyPair, issuerKeyPair);
    CertificateToken certificateOfLongChain = TestAiaCertificateUtil.createCertificate(
            TestKeyPairUtil.generateEcKeyPair("secp256r1"), intermediateKeyPair);
    CertificateToken certificateOfShortChain = TestAiaCertificateUtil.createCertificate(
            TestKeyPairUtil.generateEcKeyPair("secp256r1"), issuerKeyPair);
    mockIssuersOfChain(Arrays.asList(certificateOfLongChain, intermediate, issuer, root));
    mockIssuersOfChain(Arrays.asList(certificateOfShortChain, issuer));
    AIASource aiaSource = new CaIssuersChainLengthLimitingAiaSource(wrappedAiaSource, 2);

    assertEquals(Collections.singleton(intermediate), aiaSource.getCertificatesByAIA(certificateOfLongChain));
    assertEquals(Collections.singleton(issuer), aiaSource.getCertificatesByAIA(intermediate));
    assertEquals(Collections.singleton(issuer), aiaSource.getCertificatesByAIA(certificateOfShortChain));
    assertEquals(Collections.singleton(root), aiaSource.getCertificatesByAIA(issuer));

    assertTrue(logAppender.list.isEmpty());
  }

  private static Set<CertificateToken> validateWithDss(
          AIASource aiaSource, CertificateToken certificate, CertificateToken trustAnchor
  ) {
    CommonCertificateVerifier certificateVerifier = new CommonCertificateVerifier();
    certificateVerifier.setAIASource(aiaSource);
    if (trustAnchor != null) {
      CommonTrustedCertificateSource trustedCertificateSource = new CommonTrustedCertificateSource();
      trustedCertificateSource.addCertificate(trustAnchor);
      certificateVerifier.setTrustedCertSources(trustedCertificateSource);
    }
    SignatureValidationContext validationContext = new SignatureValidationContext();
    validationContext.initialize(certificateVerifier);
    validationContext.addCertificateTokenForVerification(certificate);
    validationContext.validate();
    return validationContext.getProcessedCertificates();
  }

  private void mockIssuersOfChain(List<CertificateToken> chain) {
    for (int i = 0; i < chain.size() - 1; ++i) {
      Mockito.doReturn(new LinkedHashSet<>(Collections.singletonList(chain.get(i + 1))))
              .when(wrappedAiaSource).getCertificatesByAIA(chain.get(i));
    }
  }

}
