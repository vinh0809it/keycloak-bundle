<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Client\Exception;

/**
 * Keycloak refused a token exchange ({@see \Vinh0809it\KeycloakBundle\Client\KeycloakClient::exchange()}):
 * the subject token does not name this client in `aud` (`access_denied`), the audience is not one
 * this client may reach or came without its scope (`invalid_request`, or `invalid_client` for an
 * audience that is no client of the realm), the subject token is expired, invalid or its session
 * ended (`invalid_request`). Keycloak 26.x answers these; `error_description` in `body` says which.
 *
 * The caller's to answer, usually as a refusal of the end user's request: retrying it changes
 * nothing. A wrong secret is still an {@see InvalidClientException}, and Keycloak being down a
 * {@see KeycloakUnavailableException}.
 */
final class ExchangeRefusedException extends RequestRefusedException
{
    public static function from(RequestRefusedException $refused): self
    {
        return new self($refused->status, $refused->error, $refused->body);
    }
}
