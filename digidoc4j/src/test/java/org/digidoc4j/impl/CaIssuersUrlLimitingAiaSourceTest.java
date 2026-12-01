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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.Set;

import static org.digidoc4j.test.util.TestAiaCertificateUtil.createCaIssuersUrls;
import static org.digidoc4j.test.util.TestAiaCertificateUtil.createCertificate;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaIssuersUrlLimitingAiaSourceTest {

  private final Logger logger = (Logger) LoggerFactory.getLogger(CaIssuersUrlLimitingAiaSource.class);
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

    Set<CertificateToken> issuers = new CaIssuersUrlLimitingAiaSource(dataLoader, 3).getCertificatesByAIA(certificate);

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

    new CaIssuersUrlLimitingAiaSource(dataLoader, 3).getCertificatesByAIA(certificate);

    Mockito.verify(dataLoader).get("http://aia.test/ca0.crt");
    Mockito.verify(dataLoader).get("http://aia.test/ca1.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_duplicateUrls_triesEachUrlOnceAndDoesNotCountDuplicates() {
    CertificateToken certificate = createCertificate(
            "http://aia.test/a.crt", "http://aia.test/a.crt", "http://aia.test/a.crt", "http://aia.test/b.crt");

    new CaIssuersUrlLimitingAiaSource(dataLoader, 3).getCertificatesByAIA(certificate);

    InOrder inOrder = Mockito.inOrder(dataLoader);
    inOrder.verify(dataLoader).get("http://aia.test/a.crt");
    inOrder.verify(dataLoader).get("http://aia.test/b.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_zeroLimit_triesAllUrlsWithoutWarning() {
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 10));

    new CaIssuersUrlLimitingAiaSource(dataLoader, 0).getCertificatesByAIA(certificate);

    Mockito.verify(dataLoader, Mockito.times(10)).get(Mockito.anyString());
    Mockito.verifyNoMoreInteractions(dataLoader);
    assertTrue(logAppender.list.isEmpty());
  }

  @Test
  void getCertificatesByAIA_firstUrlSucceeds_doesNotTryRemainingUrls() {
    CertificateToken issuer = createCertificate();
    CertificateToken certificate = createCertificate(createCaIssuersUrls("http://aia.test/ca", 3));
    Mockito.doReturn(issuer.getEncoded()).when(dataLoader).get("http://aia.test/ca0.crt");

    Set<CertificateToken> issuers = new CaIssuersUrlLimitingAiaSource(dataLoader, 3).getCertificatesByAIA(certificate);

    assertEquals(Collections.singleton(issuer), issuers);
    Mockito.verify(dataLoader).get("http://aia.test/ca0.crt");
    Mockito.verifyNoMoreInteractions(dataLoader);
  }

}
