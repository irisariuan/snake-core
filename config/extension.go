package config

import "github.com/irisariuan/snake-core/shared/config"

// Extension is a script that the person wrote.
type Extension = config.Extension

var checkExtensions = config.CheckExtensions

// ExtensionNames are the names of the extensions, never nil.
func (c *Config) ExtensionNames() []string { return config.ExtensionNames(c.Extensions) }
