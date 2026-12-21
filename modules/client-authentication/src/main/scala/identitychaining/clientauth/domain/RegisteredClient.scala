package identitychaining.clientauth.domain

import identitychaining.core.domain.*

final case class RegisteredClient(id: ClientId, credential: RegisteredCredential)
