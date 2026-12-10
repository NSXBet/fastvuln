package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NSXBet/fastvuln/packages/fastvuln"
)

// uvRemoveSyncOpts keeps options that affect the post-removal sync and
// excludes the package names and dependency section being edited.
func uvRemoveSyncOpts(args []string) (syncOpts []string, editOnly bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		key, _, inline := pythonOption(arg)
		start := i
		switch {
		case arg == "--no-sync" || arg == "--frozen" || arg == "--help" || arg == "-h":
			editOnly = true
		case arg == "--dev" || arg == "--locked" || arg == "--upgrade" || arg == "-U":
			// These only affect editing or re-locking the project.
		case key == "--optional" || key == "--group" || key == "--script" ||
			key == "--upgrade-group" || key == "--upgrade-package" || key == "-P",
			slices.Contains(uvLockValues, key), key == "--package", key == "--reinstall-package":
			if !inline {
				i++
				if i == len(args) {
					return nil, false, pythonWrapperRefusal(fmt.Sprintf("uv remove option %s needs a value", key))
				}
			}
			switch key {
			case "--script":
				editOnly = true
			case "--optional", "--group", "--upgrade-group", "--upgrade-package", "-P":
			default:
				syncOpts = append(syncOpts, args[start:i+1]...)
			}
		case slices.Contains(uvLockSwitches, arg), arg == "--active" || arg == "--reinstall" ||
			arg == "--compile-bytecode" || arg == "-vv" || arg == "-vvv" || arg == "-qq" || arg == "-qqq":
			syncOpts = append(syncOpts, arg)
		default:
			return nil, false, pythonWrapperRefusal(fmt.Sprintf("unsupported uv remove option %s; use full option names and separate short flags", key))
		}
	}
	return syncOpts, editOnly, nil
}

func planUvRemove(bin string, args, rest []string) (*installPlan, error) {
	opts, editOnly, err := uvRemoveSyncOpts(rest)
	if err != nil {
		return nil, err
	}
	if !editOnly {
		for _, key := range []string{"UV_NO_SYNC", "UV_FROZEN"} {
			value, set := os.LookupEnv(key)
			if !set {
				continue
			}
			// Match uv's boolish parser. In particular, inserting
			// --no-sync must not hide an invalid UV_NO_SYNC.
			switch strings.ToLower(value) {
			case "true", "t", "yes", "y", "on", "1":
				editOnly = true
			case "false", "f", "no", "n", "off", "0":
			default:
				return nil, pythonWrapperRefusal(fmt.Sprintf("%s is not a uv boolean; unset it or use true or false", key))
			}
		}
	}
	if editOnly {
		return planUvResolution(args, rest)
	}
	dir, err := uvWorkingDir(args)
	if err != nil {
		return nil, err
	}
	root := findUp(uvDir(dir, args, "--project", "UV_PROJECT"), "pyproject.toml")
	if root == "" {
		return nil, pythonWrapperRefusal("uv remove requires a project to check the resulting environment")
	}
	lockRoot, manifestRoot := root, root
	if findUp(filepath.Dir(root), "pyproject.toml") != "" {
		lockRoot, err = uvWorkspaceDir(bin, root)
		if err != nil {
			return nil, err
		}
	}
	if pkg, ok := flagValue(opts, "--package"); ok {
		manifestRoot, err = uvWorkspaceDir(bin, root, "--package="+pkg)
		if err != nil {
			return nil, pythonWrapperRefusal("cannot locate the member selected by uv remove --package")
		}
	}
	lock := filepath.Join(lockRoot, "uv.lock")
	python, err := planPython("uv", args, rest, dir, pythonProject)
	if err != nil {
		return nil, err
	}
	pre := len(args) - len(rest)
	edit := slices.Insert(slices.Clone(python.args), pre, "--no-sync")
	syncArgs := append(slices.Clone(args[:pre-1]), "sync", "--frozen")
	if !python.allowSource && !slices.Contains(opts, "--no-build") {
		syncArgs = append(syncArgs, "--no-build")
	}
	syncArgs = append(syncArgs, opts...)
	python.args = syncArgs

	// Only the edit phase can change the manifest and lock. After approval,
	// sync exactly the lock and project selection used by the preview.
	paths := []string{filepath.Join(manifestRoot, "pyproject.toml"), lock}
	rollback := &fileRollback{}
	return &installPlan{
		ecosystem:     "PyPI",
		python:        python,
		backup:        paths,
		rollbackFinal: rollback,
		resolve: func(ctx context.Context, env []string) ([]fastvuln.Query, error) {
			if err := checkUvPreviewVersion(ctx, bin, env); err != nil {
				return nil, err
			}
			if err := runQuiet(resolutionCommand(ctx, bin, edit...), env); err != nil {
				return nil, python.resolveError(err)
			}
			var err error
			rollback.after, err = saveFiles(paths)
			if err != nil {
				// Do not overwrite files whose edited state was not captured.
				rollback.after = savedFiles{}
				return nil, fmt.Errorf("cannot snapshot files after uv remove: %w", err)
			}
			return uvSyncQueries(ctx, bin, env, python.args, pre, python, lock)
		},
	}, nil
}
