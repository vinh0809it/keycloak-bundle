<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Security;

/**
 * A back-channel logout token {@see LogoutTokenVerifier} refused. The message says why, for the
 * log: the endpoint is public, so the caller may be anybody and should be told nothing more than
 * a 400.
 */
final class InvalidLogoutTokenException extends \RuntimeException
{
}
