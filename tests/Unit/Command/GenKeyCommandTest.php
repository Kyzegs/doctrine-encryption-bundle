<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Command;

use Kyzegs\DoctrineEncryptionBundle\Command\GenKeyCommand;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

class GenKeyCommandTest extends TestCase
{
    /**
     * Test that an encryption key of 43 characters (ending with =) is created.
     */
    public function testExecute(): void
    {
        $application = new Application();
        // Unlike add() and addCommand(), which replaced it in Symfony 7.4, available on every supported version.
        $application->addCommands([new GenKeyCommand()]);

        $command = $application->find('encrypt:genkey');

        $commandTester = new CommandTester($command);

        $commandTester->execute([
            'command' => $command->getName(),
        ]);

        // Assert that command returned success status.
        $this->assertTrue(Command::SUCCESS === $commandTester->getStatusCode());

        // Assert that the command output contains text that like: Key is: FdY6sodQZ0GJBACsDlNda/9YEycltVmtob3CIhYe5Kw=
        $this->assertMatchesRegularExpression('/Key\sis:\s(\S{43}\=)/i', $commandTester->getDisplay());
    }
}
