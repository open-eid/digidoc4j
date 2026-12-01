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
import eu.europa.esig.dss.spi.x509.aia.AIASource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * An AIA source that fetches at most the given number of issuer certificates from the wrapped AIA source one after
 * another: the issuer of a certificate, the issuer of that issuer, and so on. Certificates that are not fetched from
 * this AIA source are not counted. When the limit is reached, the issuer of the last fetched certificate is not fetched
 * and a warning is logged. Of the certificates fetched from the wrapped AIA source, only those that have signed the
 * given certificate are returned, so that every returned certificate is counted.
 */
class CaIssuersChainLengthLimitingAiaSource implements AIASource {

  private static final Logger LOGGER = LoggerFactory.getLogger(CaIssuersChainLengthLimitingAiaSource.class);

  private final AIASource aiaSource;
  private final int maxCaIssuersChainLength;
  // For each certificate fetched from the wrapped AIA source, the number of certificates fetched one after another
  // up to and including this certificate
  private final Map<CertificateToken, Integer> chainLengths = new ConcurrentHashMap<>();

  /**
   * @param aiaSource               AIA source to fetch the issuer certificates from
   * @param maxCaIssuersChainLength maximum number of issuer certificates to fetch one after another, zero if unlimited
   */
  CaIssuersChainLengthLimitingAiaSource(AIASource aiaSource, int maxCaIssuersChainLength) {
    this.aiaSource = aiaSource;
    this.maxCaIssuersChainLength = maxCaIssuersChainLength;
  }

  @Override
  public Set<CertificateToken> getCertificatesByAIA(CertificateToken certificateToken) {
    int chainLength = chainLengths.getOrDefault(certificateToken, 0);
    if (maxCaIssuersChainLength > 0 && chainLength >= maxCaIssuersChainLength) {
      LOGGER.warn("Issuer of the certificate with DSS ID <{}> will not be fetched from AIA:"
              + " the limit of {} issuer certificates fetched one after another has been reached",
              certificateToken.getDSSIdAsString(), maxCaIssuersChainLength);
      return Collections.emptySet();
    }
    Set<CertificateToken> issuers = new LinkedHashSet<>();
    for (CertificateToken issuer : aiaSource.getCertificatesByAIA(certificateToken)) {
      // The response is not trusted: only an actual issuer of the given certificate is returned and continues its chain
      if (certificateToken.isSignedBy(issuer)) {
        chainLengths.merge(issuer, chainLength + 1, Math::min);
        issuers.add(issuer);
      } else {
        LOGGER.debug("Certificate with DSS ID <{}> from AIA response is ignored: it has not signed the certificate"
                + " with DSS ID <{}>", issuer.getDSSIdAsString(), certificateToken.getDSSIdAsString());
      }
    }
    return issuers;
  }

}
