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
import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.exception.DSSExternalResourceException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;

import static org.digidoc4j.test.util.TestAiaCertificateUtil.createCaIssuersUrls;
import static org.digidoc4j.test.util.TestAiaCertificateUtil.createCertificate;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaIssuersRequestLimitingAiaSourceTest {

  private final Logger logger = (Logger) LoggerFactory.getLogger(CaIssuersRequestLimitingAiaSource.class);
  private final ListAppender<ILoggingEvent> logAppender = new ListAppender<>();
  private final DataLoader dataLoader = Mockito.mock(DataLoader.class);

  @BeforeEach
  void setUpLogging() {
    logAppender.start();
    logger.addAppender(logAppender);
  }

  @AfterEach
  void tearDownLogging() {
    logger.detachAppender(logAppender);
  }

  @Test
  void getCertificatesByAIA_moreDistinctUrlsThanLimit_triesOnlyFirstUrlsInOrderAndLogsWarning() {
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 10));

    Set<CertificateToken> issuers = new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 0).getCertificatesByAIA(certificate);

    assertTrue(issuers.isEmpty());
    InOrder inOrder = Mockito.inOrder(dataLoader);
    inOrder.verify(dataLoader).get("http://aia.test/ca0.crt");
    inOrder.verify(dataLoader).get("http://aia.test/ca1.crt");
    inOrder.verify(dataLoader).get("http://aia.test/ca2.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertEquals(1, logAppender.list.size());
    ILoggingEvent warning = logAppender.list.get(0);
    assertEquals(Level.WARN, warning.getLevel());
    assertEquals("Certificate with DSS ID <" + certificate.getDSSIdAsString() + "> has 10 distinct CA issuers URLs," +
            " only the first 3 will be tried", warning.getFormattedMessage());
  }

  @Test
  void getCertificatesByAIA_fewerUrlsThanLimit_triesAllUrlsWithoutWarning() {
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 2));

    new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 0).getCertificatesByAIA(certificate);

    Mockito.verify(dataLoader).get("http://aia.test/ca0.crt");
    Mockito.verify(dataLoader).get("http://aia.test/ca1.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_duplicateUrls_triesEachUrlOnceAndDoesNotCountDuplicates() {
    CertificateToken certificate = createCertificate(
            "http://aia.test/a.crt", "http://aia.test/a.crt", "http://aia.test/a.crt", "http://aia.test/b.crt");

    new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 0).getCertificatesByAIA(certificate);

    InOrder inOrder = Mockito.inOrder(dataLoader);
    inOrder.verify(dataLoader).get("http://aia.test/a.crt");
    inOrder.verify(dataLoader).get("http://aia.test/b.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_zeroLimit_triesAllUrlsWithoutWarning() {
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 10));

    new CaIssuersRequestLimitingAiaSource(dataLoader, 0, 0).getCertificatesByAIA(certificate);

    Mockito.verify(dataLoader, Mockito.times(10)).get(Mockito.anyString());
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_firstUrlSucceeds_doesNotTryRemainingUrls() {
    CertificateToken issuer = createCertificate();
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 3));
    Mockito.doReturn(issuer.getEncoded()).when(dataLoader).get("http://aia.test/ca0.crt");

    Set<CertificateToken> issuers = new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 0).getCertificatesByAIA(certificate);

    assertEquals(Collections.singleton(issuer), issuers);
    Mockito.verify(dataLoader).get("http://aia.test/ca0.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
  }

  @Test
  void getCertificatesByAIA_firstUrlReturnsNothing_triesNextUrlUntilOneSucceeds() {
    Mockito.doReturn(null).when(dataLoader).get("http://aia.test/ca0.crt");

    verifyNextUrlIsTriedUntilOneSucceeds("http://aia.test/ca0.crt");
  }

  @Test
  void getCertificatesByAIA_firstUrlRequestFails_triesNextUrlUntilOneSucceeds() {
    Mockito.doThrow(new DSSExternalResourceException("HTTP 404")).when(dataLoader).get("http://aia.test/ca0.crt");

    verifyNextUrlIsTriedUntilOneSucceeds("http://aia.test/ca0.crt");
  }

  @Test
  void getCertificatesByAIA_firstUrlReturnsNoCertificate_triesNextUrlUntilOneSucceeds() {
    Mockito.doReturn("<html>Not found</html>".getBytes(StandardCharsets.UTF_8))
            .when(dataLoader).get("http://aia.test/ca0.crt");

    verifyNextUrlIsTriedUntilOneSucceeds("http://aia.test/ca0.crt");
  }

  @ParameterizedTest
  @ValueSource(strings = {"http://aia.test:bad/ca0.crt", "http://aia^test/ca0.crt"})
  void getCertificatesByAIA_firstUrlIsInvalid_triesNextUrlUntilOneSucceeds(String invalidUrl) {
    // The default AIA data loader rejects the URL before resolving the host name or connecting
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> new SimpleHttpGetDataLoader().get(invalidUrl));
    assertEquals("Invalid URL: " + invalidUrl, exception.getMessage());
    Mockito.doAnswer(invocation -> new SimpleHttpGetDataLoader().get(invalidUrl)).when(dataLoader).get(invalidUrl);

    verifyNextUrlIsTriedUntilOneSucceeds(invalidUrl);
  }

  @Test
  void getCertificatesByAIA_totalTimeExceeded_triesNoFurtherUrlsAndLogsWarning() {
    mockFailingDataLoader(600);
    CertificateToken firstCertificate = createCertificate(createCaIssuersUrls("http://aia.test/first", 3));
    CertificateToken secondCertificate = createCertificate(createCaIssuersUrls("http://aia.test/second", 3));
    CaIssuersRequestLimitingAiaSource aiaSource = new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 1000);

    assertTrue(aiaSource.getCertificatesByAIA(firstCertificate).isEmpty());
    assertTrue(aiaSource.getCertificatesByAIA(secondCertificate).isEmpty());

    // The second request exceeds the limit, so neither the rest of the URLs of the first certificate nor any URL of
    // the second certificate is tried
    Mockito.verify(dataLoader).get("http://aia.test/first0.crt");
    Mockito.verify(dataLoader).get("http://aia.test/first1.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertEquals(1, logAppender.list.size());
    ILoggingEvent warning = logAppender.list.get(0);
    assertEquals(Level.WARN, warning.getLevel());
    assertEquals("Issuer of the certificate with DSS ID <" + secondCertificate.getDSSIdAsString() + "> will not be" +
            " fetched from AIA: the limit of 1000 ms for the total time of CA issuers requests has been exceeded",
            warning.getFormattedMessage());
  }

  @Test
  void getCertificatesByAIA_zeroTotalTime_triesAllUrlsWithoutWarning() {
    mockFailingDataLoader(20);
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 3));

    new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 0).getCertificatesByAIA(certificate);

    Mockito.verify(dataLoader, Mockito.times(3)).get(Mockito.anyString());
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  /**
   * Verifies that when the first CA issuers URL fails, the second one, which returns the issuer, is tried, and the
   * third one is not.
   */
  private void verifyNextUrlIsTriedUntilOneSucceeds(String failingUrl) {
    CertificateToken issuer = createCertificate();
    CertificateToken certificate = createCertificate(failingUrl, "http://aia.test/ca1.crt", "http://aia.test/ca2.crt");
    Mockito.doReturn(issuer.getEncoded()).when(dataLoader).get("http://aia.test/ca1.crt");

    Set<CertificateToken> issuers = new CaIssuersRequestLimitingAiaSource(dataLoader, 3, 0).getCertificatesByAIA(certificate);

    assertEquals(Collections.singleton(issuer), issuers);
    InOrder inOrder = Mockito.inOrder(dataLoader);
    inOrder.verify(dataLoader).get(failingUrl);
    inOrder.verify(dataLoader).get("http://aia.test/ca1.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  private void mockFailingDataLoader(long delayInMillis) {
    Mockito.doAnswer(invocation -> {
      Thread.sleep(delayInMillis);
      return null;
    }).when(dataLoader).get(Mockito.anyString());
  }
}
