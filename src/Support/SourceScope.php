<?php

declare(strict_types=1);

namespace ShieldCI\Support;

/**
 * One open bracket while SourceRedactor reads a snippet, and what is known inside it.
 *
 * @internal
 */
final class SourceScope
{
    public const BLOCK = 'block';

    public const VALUES = 'values';

    public const INDEX = 'index';

    public const CALL = 'call';

    /** Whether a literal standing here is the value of a secret. */
    public bool $secret;

    /** The same, as it was before a comparison changed it. Null outside one. */
    public ?bool $beforeComparison = null;

    /** Whether a value that reads as a rule or a message is hidden as well. */
    public bool $strict = false;

    /** The last name or literal read, which an operator after it gives a value to. */
    public string $name = '';

    /** The name the current value belongs to. */
    public string $key = 'password';

    /** What the previous token was: name, variable, member, literal, close, called, or other. */
    public string $previous = 'other';

    /** Whether an entry of this scope names a secret, which makes a "key" beside it one too. */
    public bool $holdsSecret = false;

    /** Whether the bracket after the next one opens the arms of a match. */
    public bool $expectsArms = false;

    /** Whether the next operand is appended to a text that ends in a secret's name: '?token='. */
    public bool $completesSecret = false;

    /** Whether the operand being read comes from the request, where a "key" is a credential. */
    public bool $readsRequest = false;

    /** What a closed pair of brackets holds, or what stands before a "??", for a comparison. */
    public ?string $operand = null;

    /** The secret a declaration names before its type: const apiKey: string = 'x'. */
    public ?string $annotated = null;

    /** Whether a "name" or "key" in this scope is that of a secret, so a "value" beside it is one. */
    public bool $describesSecret = false;

    public bool $declaresConstant = false;

    /** Whether the value being read is a list of secrets, as the name before it says. */
    public bool $namesList = false;

    public int $openTernaries = 0;

    public int $argument = 0;

    public ?string $firstLiteral = null;

    public function __construct(
        public readonly string $type,
        public readonly bool $inherited = false,
        public readonly string $callee = '',
        public readonly bool $isMethod = false,
        /** Whether the value of every entry is secret, whatever its key. */
        public readonly bool $isList = false,
    ) {
        $this->secret = $inherited;
    }

    public function endComparison(): void
    {
        $this->secret = $this->beforeComparison ?? $this->secret;
        $this->beforeComparison = null;
    }
}
