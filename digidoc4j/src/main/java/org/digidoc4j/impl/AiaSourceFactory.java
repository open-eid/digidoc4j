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

import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.client.http.Protocol;
import eu.europa.esig.dss.spi.x509.aia.AIASource;
import org.digidoc4j.AIASourceFactory;
import org.digidoc4j.Configuration;
import org.digidoc4j.Constant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;

/**
 * Manages the creation of AIA sources.
 */
public class AiaSourceFactory implements AIASourceFactory {

  private static final Logger logger = LoggerFactory.getLogger(AiaSourceFactory.class);

  private final Configuration configuration;

  public AiaSourceFactory(Configuration configuration) {
    this.configuration = configuration;
  }

  @Override
  public AIASource create() {
    if (configuration.getAiaSourceFactory() != null) {
      logger.debug("Using custom AIA source factory provided by the configuration");
      return configuration.getAiaSourceFactory().create();
    } else if (configuration.getAiaDataLoaderFactory() != null) {
      logger.debug("Creating AIA source with CA issuers limits using custom AIA data loader factory provided by"
                + " configuration");
      return limitCaIssuersChainLength(createCaIssuersLimitingAiaSource(configuration.getAiaDataLoaderFactory().create()));
    } else {
      logger.debug("Creating AIA source with CA issuers limits and default AIA data loader");
      CaIssuersRequestLimitingAiaSource aiaSource = createCaIssuersLimitingAiaSource(createDefaultAiaDataLoader());
      // The default AIA data loader supports no other protocols, so their URLs must not use up the limit of URLs
      aiaSource.setAcceptedProtocols(Arrays.asList(Protocol.HTTP, Protocol.HTTPS));
      return limitCaIssuersChainLength(aiaSource);
    }
  }

  private CaIssuersRequestLimitingAiaSource createCaIssuersLimitingAiaSource(DataLoader dataLoader) {
    return new CaIssuersRequestLimitingAiaSource(dataLoader, configuration.getAiaMaxCaIssuersUrls(),
            configuration.getAiaMaxCaIssuersTotalTime());
  }

  private AIASource limitCaIssuersChainLength(AIASource aiaSource) {
    return new CaIssuersChainLengthLimitingAiaSource(aiaSource, configuration.getAiaMaxCaIssuersChainLength());
  }

  private DataLoader createDefaultAiaDataLoader() {
    return AiaDataLoaderFactory.createDefaultAiaDataLoader(configuration, Constant.USER_AGENT_STRING);
  }

}
