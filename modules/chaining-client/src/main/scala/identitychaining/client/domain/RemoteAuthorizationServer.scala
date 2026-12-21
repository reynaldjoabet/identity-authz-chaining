package identitychaining.client.domain

import identitychaining.core.domain.*

/** Another party's AS, as a client needs it to call it: its issuer, which is the `aud` of a `private_key_jwt` client
  * assertion (RFC 10070), and its token endpoint.
  *
  * Read it from the AS's metadata with [[identitychaining.client.service.DiscoveryService.authorizationServer]], or
  * write it down when it is known in advance.
  */
final case class RemoteAuthorizationServer(issuer: IssuerId, tokenEndpoint: HttpsUrl) derives CanEqual
