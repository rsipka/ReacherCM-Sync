package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func settingsKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := createSettingsKey(path); err != nil {
			return nil, fmt.Errorf("could not create SETTINGS_KEY_FILE: %w", err)
		}
		key, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("could not read SETTINGS_KEY_FILE: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("SETTINGS_KEY_FILE must contain exactly 32 raw bytes")
	}
	return key, nil
}

func createSettingsKey(path string) error {
	key := make([]byte, 32)
	rand.Read(key)
	file, err := os.CreateTemp(filepath.Dir(path), ".settings-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(key)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	// Publish a complete key and preserve a key installed by another process.
	if err := os.Link(file.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}
