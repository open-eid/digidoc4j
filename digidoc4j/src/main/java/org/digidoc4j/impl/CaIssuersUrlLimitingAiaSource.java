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

import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.x509.aia.DefaultAIASource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * An AIA source that tries at most the given number of distinct CA issuers URLs of a certificate.
 * The URLs are tried in the order they appear in the certificate, until one of them succeeds. Duplicate URLs are not
 * counted. If a certificate has more distinct URLs than allowed, only the first ones are tried and a warning is logged.
 */
class CaIssuersUrlLimitingAiaSource extends DefaultAIASource {

  private static final Logger LOGGER = LoggerFactory.getLogger(CaIssuersUrlLimitingAiaSource.class);

  private final int maxCaIssuersUrls;

  /**
   * @param dataLoader       data loader for fetching the issuer certificates
   * @param maxCaIssuersUrls maximum number of distinct CA issuers URLs to try per certificate, zero if unlimited
   */
  CaIssuersUrlLimitingAiaSource(DataLoader dataLoader, int maxCaIssuersUrls) {
    super(dataLoader);
    this.maxCaIssuersUrls = maxCaIssuersUrls;
  }

  @Override
  protected List<String> getCAIssuersUrls(CertificateToken certificateToken) {
    List<String> urls = new ArrayList<>(new LinkedHashSet<>(super.getCAIssuersUrls(certificateToken)));
    if (maxCaIssuersUrls > 0 && urls.size() > maxCaIssuersUrls) {
      LOGGER.warn("Certificate with DSS ID <{}> has {} distinct CA issuers URLs, only the first {} will be tried",
              certificateToken.getDSSIdAsString(), urls.size(), maxCaIssuersUrls);
      return urls.subList(0, maxCaIssuersUrls);
    }
    return urls;
  }

}
