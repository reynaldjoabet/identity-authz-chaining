package identitychaining.oauth

import identitychaining.model.*

final case class RegisteredClient(id: ClientId, credential: RegisteredCredential)
