package identitychaining.clientauth.domain

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.ClientAuthMethod

/** A client whose credentials checked out. */
final case class AuthenticatedClient(id: ClientId, method: ClientAuthMethod) derives CanEqual
