<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Security;

use Jose\Component\Core\AlgorithmManager;
use Psr\Log\LoggerInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\AccessToken\AccessTokenHandlerInterface;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Vinh0809it\KeycloakBundle\Client\Exception\KeycloakUnavailableException;

/**
 * Verifies the `logout_token` a realm posts to a back-channel logout URL (OpenID Connect
 * Back-Channel Logout 1.0, 2.6), for the clients whose sessions this service follows.
 *
 * That URL is public, so the token is all that stops anyone from posting another member's `sid`
 * to sign them out. It is verified by Symfony's own `oidc` handler, as the firewall verifies an
 * access token: the realm's signature with its discovered keys (refetched once when they rotate),
 * `iss`, `iat` and `exp`, and one of the clients in `aud`, since a logout token is addressed to the
 * client the session was signed in to. On top of that: the back-channel logout event, a `sid`, and
 * no `nonce`, which is what keeps an ID token of the same client from passing for one.
 *
 * Keycloak puts the `sid` in only when the client's "Backchannel logout session required" is on
 * (`backchannel.logout.session.required`); a token without one is refused.
 *
 * ```php
 * try {
 *     $ended = $verifier->verify($request->request->getString('logout_token'));
 * } catch (InvalidLogoutTokenException $e) {
 *     $logger->warning('Refused a back-channel logout: '.$e->getMessage());
 *
 *     return new Response('', 400, ['Cache-Control' => 'no-store']);
 * }
 * $sessions->revoke($ended->sid);
 *
 * return new Response('', 200, ['Cache-Control' => 'no-store']);
 * ```
 */
final readonly class LogoutTokenVerifier
{
    public const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * @param array<string, AccessTokenHandlerInterface> $handlers client id => the handler verifying the tokens addressed to it
     */
    public function __construct(
        private array $handlers,
    ) {
    }

    /**
     * @param array{url: string, issuer: ?string} $realm   the realm the clients belong to
     * @param list<string>                        $clients the client ids whose sessions are followed
     */
    public static function create(
        AlgorithmManager $algorithms,
        HttpClientInterface $http,
        CacheInterface $discoveryCache,
        array $realm,
        array $clients,
        int $leeway = 0,
        ?LoggerInterface $logger = null,
        string $cacheKey = 'keycloak.backchannel_logout.oidc_configuration',
    ): self {
        $handlers = [];
        foreach ($clients as $client) {
            $handlers[$client] = RealmTokenHandlerFactory::createForLogoutTokens($algorithms, $http, $discoveryCache, $cacheKey, $realm, $client, $logger, $leeway);
        }

        return new self($handlers);
    }

    /**
     * @throws InvalidLogoutTokenException  when the token is not a logout token the realm signed for one of the clients
     * @throws KeycloakUnavailableException when the realm's keys could not be fetched to tell
     */
    public function verify(#[\SensitiveParameter] string $logoutToken): LogoutToken
    {
        $clientId = $this->addressee($logoutToken);
        if (null === $clientId) {
            throw new InvalidLogoutTokenException(\sprintf('Its "aud" names none of the clients whose sessions are followed (%s).', implode(', ', array_keys($this->handlers))));
        }

        try {
            $badge = $this->handlers[$clientId]->getUserBadgeFrom($logoutToken);
        } catch (AuthenticationException $e) {
            throw new InvalidLogoutTokenException(\sprintf('It does not verify: %s', $e->getMessage()), 0, $e);
        }

        /** @var array<string, mixed> $claims */
        $claims = $badge->getAttributes() ?? [];
        if (!\is_array($claims['events'] ?? null) || !\array_key_exists(self::EVENT, $claims['events'])) {
            throw new InvalidLogoutTokenException('It carries no back-channel logout event.');
        }
        if (\array_key_exists('nonce', $claims)) {
            throw new InvalidLogoutTokenException('It carries a "nonce", as an ID token does.');
        }

        return new LogoutToken($badge->getUserIdentifier(), \is_string($claims['sub'] ?? null) ? $claims['sub'] : null, $clientId, $claims);
    }

    /**
     * The client the token says it is addressed to, read unverified: it only picks the handler,
     * which then checks `aud` against that client itself.
     */
    private function addressee(string $token): ?string
    {
        $payload = explode('.', $token)[1] ?? '';
        $claims = json_decode((string) base64_decode(strtr($payload, '-_', '+/'), true), true);
        $audience = \is_array($claims) ? ($claims['aud'] ?? null) : null;

        foreach (\is_array($audience) ? $audience : [$audience] as $client) {
            if (\is_string($client) && isset($this->handlers[$client])) {
                return $client;
            }
        }

        return null;
    }
}
