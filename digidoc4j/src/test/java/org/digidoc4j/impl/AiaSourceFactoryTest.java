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
import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.validation.SignatureValidationContext;
import eu.europa.esig.dss.spi.x509.aia.AIASource;
import org.digidoc4j.AIASourceFactory;
import org.digidoc4j.AbstractTest;
import org.digidoc4j.Configuration;
import org.digidoc4j.DataLoaderFactory;
import org.digidoc4j.test.util.TestAiaCertificateUtil;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.Mockito;

import java.util.Collections;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiaSourceFactoryTest extends AbstractTest {

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @Test
  void testDefaultAiaSourceCreatedWhenNoCustomDataLoaderFactoryConfigured() {
    AIASource aiaSource = new AiaSourceFactory(configuration).create();
    MatcherAssert.assertThat(aiaSource, Matchers.instanceOf(CaIssuersChainLengthLimitingAiaSource.class));
    // It is currently not possible to access the data loader wrapped inside the DefaultAIASource
  }

  @Test
  void testCustomAiaSourceCreatedWhenCustomAiaSourceFactoryConfigured() {
    AIASource mockAiaSource = Mockito.mock(AIASource.class);
    AIASourceFactory mockAiaSourceFactory = Mockito.mock(AIASourceFactory.class);
    Mockito.doReturn(mockAiaSource).when(mockAiaSourceFactory).create();
    configuration.setAiaSourceFactory(mockAiaSourceFactory);

    AIASource aiaSource = new AiaSourceFactory(configuration).create();
    assertSame(mockAiaSource, aiaSource);

    Mockito.verify(mockAiaSourceFactory).create();
    Mockito.verifyNoMoreInteractions(mockAiaSourceFactory, mockAiaSource);
  }

  @Test
  void testCustomAiaSourceCreatedWhenCustomAiaSourceFactoryAndCustomAiaDataLoaderFactoryConfigured() {
    AIASource mockAiaSource = Mockito.mock(AIASource.class);
    AIASourceFactory mockAiaSourceFactory = Mockito.mock(AIASourceFactory.class);
    Mockito.doReturn(mockAiaSource).when(mockAiaSourceFactory).create();
    configuration.setAiaSourceFactory(mockAiaSourceFactory);
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);

    AIASource aiaSource = new AiaSourceFactory(configuration).create();
    assertSame(mockAiaSource, aiaSource);

    Mockito.verify(mockAiaSourceFactory).create();
    Mockito.verifyNoMoreInteractions(mockAiaSourceFactory, mockAiaSource, mockDataLoaderFactory);
  }

  @Test
  void testCustomAiaSourceCreatedWhenCustomAiaDataLoaderFactoryConfiguredAndNoCustomAiaSourceFactoryConfigured() {
    DataLoader mockDataLoader = Mockito.mock(DataLoader.class);
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    Mockito.doReturn(mockDataLoader).when(mockDataLoaderFactory).create();
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);

    AIASource aiaSource = new AiaSourceFactory(configuration).create();
    MatcherAssert.assertThat(aiaSource, Matchers.instanceOf(CaIssuersChainLengthLimitingAiaSource.class));
    // It is currently not possible to access the data loader wrapped inside the DefaultAIASource
    Mockito.verify(mockDataLoaderFactory).create();
    Mockito.verifyNoMoreInteractions(mockDataLoaderFactory, mockDataLoader);
  }

  @Test
  void testDefaultAiaSourceTriesAtMostConfiguredNumberOfCaIssuersUrls() {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    configuration.setAiaMaxCaIssuersUrls(2);
    CertificateToken certificate = TestAiaCertificateUtil.createCertificate(
            TestAiaCertificateUtil.createCaIssuersUrls(wireMock.baseUrl() + "/aia/ca", 5));

    new AiaSourceFactory(configuration).create().getCertificatesByAIA(certificate);

    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void testAiaSourceWithCustomAiaDataLoaderFactoryTriesAtMostConfiguredNumberOfCaIssuersUrls() {
    DataLoader mockDataLoader = Mockito.mock(DataLoader.class);
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    Mockito.doReturn(mockDataLoader).when(mockDataLoaderFactory).create();
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);
    configuration.setAiaMaxCaIssuersUrls(2);
    CertificateToken certificate = TestAiaCertificateUtil.createCertificate(
            TestAiaCertificateUtil.createCaIssuersUrls("http://aia.test/ca", 5));

    new AiaSourceFactory(configuration).create().getCertificatesByAIA(certificate);

    Mockito.verify(mockDataLoader, Mockito.times(2)).get(Mockito.anyString());
    Mockito.verifyNoMoreInteractions(mockDataLoader);
  }

  @Test
  void testAiaSourceWithCustomAiaDataLoaderFactoryStopsCaIssuersRequestsWhenTotalTimeIsExceeded() {
    DataLoader mockDataLoader = Mockito.mock(DataLoader.class);
    Mockito.doAnswer(invocation -> {
      Thread.sleep(600);
      return null;
    }).when(mockDataLoader).get(Mockito.anyString());
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    Mockito.doReturn(mockDataLoader).when(mockDataLoaderFactory).create();
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);
    configuration.setAiaMaxCaIssuersTotalTime(1000);
    CertificateToken certificate = TestAiaCertificateUtil.createCertificate(
            TestAiaCertificateUtil.createCaIssuersUrls("http://aia.test/ca", 3));

    new AiaSourceFactory(configuration).create().getCertificatesByAIA(certificate);

    Mockito.verify(mockDataLoader, Mockito.times(2)).get(Mockito.anyString());
    Mockito.verifyNoMoreInteractions(mockDataLoader);
  }

  @Test
  void testDefaultAiaSourceDoesNotCountCaIssuersUrlsOfUnsupportedProtocols() {
    wireMock.stubFor(get(urlPathMatching("/aia/.*")).willReturn(aResponse().withStatus(404)));
    configuration.setAiaMaxCaIssuersUrls(3);
    CertificateToken certificate = TestAiaCertificateUtil.createCertificate(
            "ldap://aia.test/ca0", "ldap://aia.test/ca1", "ldap://aia.test/ca2", wireMock.baseUrl() + "/aia/ca.crt");

    new AiaSourceFactory(configuration).create().getCertificatesByAIA(certificate);

    wireMock.verify(exactly(1), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void testAiaSourceWithCustomAiaDataLoaderFactoryTriesCaIssuersUrlsOfAllProtocols() {
    DataLoader mockDataLoader = Mockito.mock(DataLoader.class);
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    Mockito.doReturn(mockDataLoader).when(mockDataLoaderFactory).create();
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);
    CertificateToken certificate = TestAiaCertificateUtil.createCertificate(
            "ldap://aia.test/ca", "http://aia.test/ca.crt");

    new AiaSourceFactory(configuration).create().getCertificatesByAIA(certificate);

    Mockito.verify(mockDataLoader).get("ldap://aia.test/ca");
    Mockito.verify(mockDataLoader).get("http://aia.test/ca.crt");
    Mockito.verifyNoMoreInteractions(mockDataLoader);
  }

  @Test
  void testDefaultAiaSourceFetchesAtMostConfiguredNumberOfIssuersOneAfterAnother() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(4, wireMock.baseUrl() + "/aia/ca");
    for (int i = 1; i < chain.size(); ++i) {
      wireMock.stubFor(get(urlPathEqualTo("/aia/ca" + i + ".crt")).willReturn(aResponse().withBody(chain.get(i).getEncoded())));
    }
    configuration.setAiaMaxCaIssuersChainLength(2);
    AIASource aiaSource = new AiaSourceFactory(configuration).create();

    assertEquals(Collections.singleton(chain.get(1)), aiaSource.getCertificatesByAIA(chain.get(0)));
    assertEquals(Collections.singleton(chain.get(2)), aiaSource.getCertificatesByAIA(chain.get(1)));
    assertTrue(aiaSource.getCertificatesByAIA(chain.get(2)).isEmpty());

    wireMock.verify(exactly(2), getRequestedFor(urlPathMatching("/aia/.*")));
  }

  @Test
  void testAiaSourceWithCustomAiaDataLoaderFactoryFetchesAtMostConfiguredNumberOfIssuersOneAfterAnother() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(4, "http://aia.test/ca");
    DataLoader mockDataLoader = Mockito.mock(DataLoader.class);
    for (int i = 1; i < chain.size(); ++i) {
      Mockito.doReturn(chain.get(i).getEncoded()).when(mockDataLoader).get("http://aia.test/ca" + i + ".crt");
    }
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    Mockito.doReturn(mockDataLoader).when(mockDataLoaderFactory).create();
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);
    configuration.setAiaMaxCaIssuersChainLength(2);
    AIASource aiaSource = new AiaSourceFactory(configuration).create();

    assertEquals(Collections.singleton(chain.get(1)), aiaSource.getCertificatesByAIA(chain.get(0)));
    assertEquals(Collections.singleton(chain.get(2)), aiaSource.getCertificatesByAIA(chain.get(1)));
    assertTrue(aiaSource.getCertificatesByAIA(chain.get(2)).isEmpty());

    Mockito.verify(mockDataLoader).get("http://aia.test/ca1.crt");
    Mockito.verify(mockDataLoader).get("http://aia.test/ca2.crt");
    Mockito.verifyNoMoreInteractions(mockDataLoader);
  }

  @Test
  void testAiaSourceLimitsNumberOfIssuersFetchedOneAfterAnotherWhenDssBuildsCertificateChain() {
    List<CertificateToken> chain = TestAiaCertificateUtil.createCertificateChain(8, "http://aia.test/ca");
    DataLoader mockDataLoader = Mockito.mock(DataLoader.class);
    for (int i = 1; i < chain.size(); ++i) {
      Mockito.doReturn(chain.get(i).getEncoded()).when(mockDataLoader).get("http://aia.test/ca" + i + ".crt");
    }
    DataLoaderFactory mockDataLoaderFactory = Mockito.mock(DataLoaderFactory.class);
    Mockito.doReturn(mockDataLoader).when(mockDataLoaderFactory).create();
    configuration.setAiaDataLoaderFactory(mockDataLoaderFactory);
    configuration.setAiaMaxCaIssuersChainLength(3);
    CommonCertificateVerifier certificateVerifier = new CommonCertificateVerifier();
    certificateVerifier.setAIASource(new AiaSourceFactory(configuration).create());
    SignatureValidationContext validationContext = new SignatureValidationContext();
    validationContext.initialize(certificateVerifier);
    validationContext.addCertificateTokenForVerification(chain.get(0));

    validationContext.validate();

    Mockito.verify(mockDataLoader).get("http://aia.test/ca1.crt");
    Mockito.verify(mockDataLoader).get("http://aia.test/ca2.crt");
    Mockito.verify(mockDataLoader).get("http://aia.test/ca3.crt");
    Mockito.verifyNoMoreInteractions(mockDataLoader);
  }

  @Override
  protected void before() {
    configuration = Configuration.of(Configuration.Mode.TEST);
  }

}
