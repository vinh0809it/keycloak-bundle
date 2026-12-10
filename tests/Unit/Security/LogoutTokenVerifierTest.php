<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Tests\Unit\Security;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Signature\Algorithm\RS256;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Vinh0809it\KeycloakBundle\Client\Exception\KeycloakUnavailableException;
use Vinh0809it\KeycloakBundle\Security\InvalidLogoutTokenException;
use Vinh0809it\KeycloakBundle\Security\LogoutTokenVerifier;
use Vinh0809it\KeycloakBundle\Test\KeycloakStub;

/**
 * A back-channel logout URL is public: the logout token is its only credential, so anything the
 * realm did not sign as a logout token for one of the followed clients is refused.
 */
final class LogoutTokenVerifierTest extends TestCase
{
    private const ISSUER = 'https://sso.test/realms/customers';

    private KeycloakStub $realm;
    private LogoutTokenVerifier $verifier;

    protected function setUp(): void
    {
        KeycloakStub::reset();
        $cache = new ArrayAdapter();
        $this->realm = new KeycloakStub(self::ISSUER, sys_get_temp_dir().'/keycloak-bundle-tests', $cache);
        $this->verifier = LogoutTokenVerifier::create(
            new AlgorithmManager([new RS256()]),
            new MockHttpClient($this->realm),
            $cache,
            ['url' => 'http://keycloak:8080/realms/customers', 'issuer' => self::ISSUER],
            ['app', 'web'],
        );
    }

    public function testTheSessionThatEndedIsNamed(): void
    {
        $ended = $this->verifier->verify($this->realm->logoutToken('sid-1', 'app', 'user-1'));

        self::assertSame(['sid-1', 'user-1', 'app'], [$ended->sid, $ended->sub, $ended->clientId]);
        self::assertSame('Logout', $ended->claims['typ']);
    }

    public function testEachFollowedClientIsAccepted(): void
    {
        self::assertSame('web', $this->verifier->verify($this->realm->logoutToken('sid-1', 'web'))->clientId);
        self::assertSame('web', $this->verifier->verify($this->realm->logoutToken('sid-1', 'web', null, ['aud' => ['other', 'web']]))->clientId);
    }

    public function testATokenWithoutASubStillNamesItsSession(): void
    {
        self::assertNull($this->verifier->verify($this->realm->logoutToken('sid-1', 'app'))->sub);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function notALogoutTokenForAFollowedClient(): iterable
    {
        yield 'addressed to another client' => [['aud' => 'other'], '"aud" names none'];
        yield 'addressed to an audience' => [['aud' => 'my-api'], '"aud" names none'];
        yield 'of another issuer' => [['iss' => 'https://sso.test/realms/staff'], 'does not verify'];
        yield 'expired' => [['exp' => time() - 600], 'does not verify'];
        yield 'without the logout event' => [['events' => ['http://schemas.openid.net/event/other' => []]], 'no back-channel logout event'];
        yield 'with a nonce, as an ID token has' => [['nonce' => 'n-0S6_WzA2Mj'], '"nonce"'];
        yield 'without a sid' => [['sid' => ''], 'does not verify'];
    }

    /**
     * @param array<string, mixed> $claims
     */
    #[DataProvider('notALogoutTokenForAFollowedClient')]
    public function testATokenThatIsNotALogoutTokenForAFollowedClientIsRefused(array $claims, string $why): void
    {
        $this->expectException(InvalidLogoutTokenException::class);
        $this->expectExceptionMessage($why);

        $this->verifier->verify($this->realm->logoutToken('sid-1', 'app', 'user-1', $claims));
    }

    public function testAnAccessTokenOfTheClientIsRefused(): void
    {
        $this->expectException(InvalidLogoutTokenException::class);
        $this->expectExceptionMessage('no back-channel logout event');

        $this->verifier->verify($this->realm->sign(['aud' => 'app', 'sub' => 'user-1', 'sid' => 'sid-1', 'typ' => 'Bearer']));
    }

    public function testATokenSignedWithAnotherKeyIsRefused(): void
    {
        $forger = new KeycloakStub('https://forger.test/realms/customers', sys_get_temp_dir().'/keycloak-bundle-tests', new ArrayAdapter());

        $this->expectException(InvalidLogoutTokenException::class);
        $this->expectExceptionMessage('does not verify');

        $this->verifier->verify($forger->logoutToken('sid-1', 'app', 'user-1', ['iss' => self::ISSUER]));
    }

    public function testWhatIsNotAJwtIsRefused(): void
    {
        $this->expectException(InvalidLogoutTokenException::class);

        $this->verifier->verify('not-a-jwt');
    }

    public function testARealmThatCannotBeReachedIsUnavailableNotARefusal(): void
    {
        $this->realm->failWith(503);

        $this->expectException(KeycloakUnavailableException::class);

        $this->verifier->verify($this->realm->logoutToken('sid-1', 'app'));
    }
}
