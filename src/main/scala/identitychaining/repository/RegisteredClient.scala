package identitychaining.repository

import identitychaining.model.*

final case class RegisteredClient(id: ClientId, credential: RegisteredCredential)
