package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/betterleaks/betterleaks/v2/fingerprint"
	"golang.org/x/term"
)

const maxFingerprintBytes = 1024 * 1024

const fingerprintHMACKeyEnv = "BETTERLEAKS_FINGERPRINT_HMAC_KEY"

func fingerprintKey(explicit *string) ([]byte, error) {
	if explicit != nil {
		if *explicit == "" {
			return nil, errors.New("--hmac-key must not be empty")
		}
		return []byte(*explicit), nil
	}
	key, set := os.LookupEnv(fingerprintHMACKeyEnv)
	if !set {
		return nil, nil
	}
	if key == "" {
		return nil, fmt.Errorf("%s must not be empty when set", fingerprintHMACKeyEnv)
	}
	return []byte(key), nil
}

type FingerprintCmd struct {
	HMACKey *string `name:"hmac-key" placeholder:"KEY" help:"HMAC fingerprint key; overrides BETTERLEAKS_FINGERPRINT_HMAC_KEY."`
}

func (cmd *FingerprintCmd) Run(runtime *commandRuntime) error {
	key, err := fingerprintKey(cmd.HMACKey)
	if err != nil {
		return err
	}
	secret, err := readFingerprintInput(runtime.logContext(), runtime.stdin, runtime.stderr, terminalPrompt{
		isTerminal:   term.IsTerminal,
		getState:     term.GetState,
		restore:      term.Restore,
		readPassword: term.ReadPassword,
	})
	if err != nil {
		return err
	}
	if len(secret) == 0 {
		return errors.New("secret must not be empty")
	}
	if len(secret) > maxFingerprintBytes {
		return fmt.Errorf("secret exceeds maximum size of %d bytes", maxFingerprintBytes)
	}
	_, err = fmt.Fprintln(runtime.stdout, fingerprint.Format(fingerprint.SumWithKey(secret, key)))
	return err
}

type terminalPrompt struct {
	isTerminal   func(int) bool
	getState     func(int) (*term.State, error)
	restore      func(int, *term.State) error
	readPassword func(int) ([]byte, error)
}

func readFingerprintInput(ctx context.Context, in io.Reader, stderr io.Writer, prompt terminalPrompt) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if file, ok := in.(interface{ Fd() uintptr }); ok && prompt.isTerminal(int(file.Fd())) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fd := int(file.Fd())
		var (
			state    *term.State
			stateErr error
		)
		if prompt.getState != nil {
			state, stateErr = prompt.getState(fd)
		}
		_, _ = fmt.Fprint(stderr, "Secret: ")
		type passwordResult struct {
			secret []byte
			err    error
		}
		done := make(chan passwordResult, 1)
		go func() {
			if ctx.Err() != nil {
				return
			}
			secret, err := prompt.readPassword(fd)
			done <- passwordResult{secret: secret, err: err}
		}()
		select {
		case res := <-done:
			_, _ = fmt.Fprintln(stderr)
			return res.secret, res.err
		case <-ctx.Done():
			if stateErr == nil && state != nil && prompt.restore != nil {
				_ = prompt.restore(fd, state)
			}
			_, _ = fmt.Fprintln(stderr)
			return nil, ctx.Err()
		}
	}
	input, closeInput := cancellableStdin(ctx, in)
	defer closeInput()
	return io.ReadAll(io.LimitReader(input, maxFingerprintBytes+1))
}
