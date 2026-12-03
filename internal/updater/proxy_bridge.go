package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const proxyBridgeStagePrefix = ".wb2api-stage-bridge-"

type missingUpdateBinary struct {
	name string
}

func (e missingUpdateBinary) Error() string { return "更新压缩包中未找到 " + e.name }

func (m *Manager) RequireProxyBridge() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requireProxyBridge = true
}

func proxyBridgeBinaryName() string {
	if runtime.GOOS == "windows" {
		return "wb2api-proxy-bridge.exe"
	}
	return "wb2api-proxy-bridge"
}

func stageProxyBridge(archivePath, dir string, required bool) (string, error) {
	name := proxyBridgeBinaryName()
	file, err := os.CreateTemp(dir, proxyBridgeStagePrefix+"*"+filepath.Ext(name))
	if err != nil {
		return "", err
	}
	path := file.Name()
	staged := false
	defer func() {
		if !staged {
			os.Remove(path)
		}
	}()
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := extractBinary(archivePath, path, name); err != nil {
		var missing missingUpdateBinary
		if !required && errors.As(err, &missing) {
			return "", nil
		}
		return "", err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o755); err != nil {
			return "", err
		}
	}
	staged = true
	return path, nil
}

func replaceUpdateBinaries(stagePath, targetPath, bridgeStagePath string) (func() error, func(), error) {
	if bridgeStagePath == "" {
		return replaceBinaryWithRollback(stagePath, targetPath)
	}
	bridgeTarget := filepath.Join(filepath.Dir(targetPath), proxyBridgeBinaryName())
	restoreBridge, cleanupBridge, err := replaceProxyBridge(bridgeStagePath, bridgeTarget)
	if err != nil {
		return nil, nil, fmt.Errorf("替换代理桥接程序: %w", err)
	}
	restoreMain, cleanupMain, err := replaceBinaryWithRollback(stagePath, targetPath)
	if err != nil {
		return nil, nil, errors.Join(err, restoreBridge())
	}
	restore := func() error { return errors.Join(restoreBridge(), restoreMain()) }
	cleanup := func() {
		cleanupBridge()
		cleanupMain()
	}
	return restore, cleanup, nil
}

func replaceProxyBridge(stagePath, targetPath string) (func() error, func(), error) {
	info, err := os.Lstat(targetPath)
	if os.IsNotExist(err) {
		if err := os.Rename(stagePath, targetPath); err != nil {
			return nil, nil, err
		}
		return func() error { return removeFileRetrying(targetPath, exeReleaseBudget) }, func() {}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		return nil, nil, errors.New("代理桥接程序目标必须是普通文件或符号链接")
	}
	// The parent can exit while its bridge is still releasing its image handle.
	deadline := time.Now().Add(5 * time.Second)
	for {
		restore, cleanup, err := replaceBinaryWithRollback(stagePath, targetPath)
		var renameErr *os.LinkError
		if runtime.GOOS != "windows" || !errors.As(err, &renameErr) ||
			renameErr.Old != targetPath || renameErr.New != targetPath+".old" || !time.Now().Before(deadline) {
			return restore, cleanup, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}
