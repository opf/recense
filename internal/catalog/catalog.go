package catalog

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/kernel"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/bmatcuk/doublestar/v4"
	_ "github.com/glebarez/go-sqlite" // Registers the driver for Syft's RPM database cataloger (matching Grype's SQLite driver).
	"github.com/opf/recense/internal/protocol"
)

// Options describes a directory scan and the destination of its Syft JSON.
type Options struct {
	Root string
	// BasePath defines the namespace for absolute paths and symlinks. It defaults to Root.
	BasePath string
	// Excludes lists paths relative to Root. A literal path excludes its subtree.
	// The form "./path/**" excludes descendants of path.
	Excludes       []string
	OutputSBOMPath string
	// TempDir is the parent for the on-disk indexes. Empty uses the OS temporary directory.
	TempDir string
}

// CatalogStats summarizes a completed directory scan.
type CatalogStats struct {
	PackageCount int
}

// CatalogDirectory catalogs a directory with Syft's image catalogers and writes a Syft JSON file.
func CatalogDirectory(ctx context.Context, opts Options) (_ *CatalogStats, err error) {
	if opts.Root == "" || opts.OutputSBOMPath == "" {
		return nil, errors.New("catalog root and SBOM output path are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	src, err := newDiskSource(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer func() {
		if src != nil {
			err = errors.Join(err, src.Close())
		}
	}()

	cfg := syft.DefaultCreateSBOMConfig().
		WithTool("syft", protocol.SyftVersion).
		WithParallelism(1).
		WithoutFiles().
		WithRelationshipsConfig(
			cataloging.DefaultRelationshipsConfig().
				WithPackageFileOwnership(false),
		).
		WithCatalogerSelection(cataloging.SelectionRequest{
			DefaultNamesOrTags: []string{"image"},
			RemoveNamesOrTags:  []string{"file", graalVMCatalogerName},
		}).
		WithCatalogers(
			pkgcataloging.NewAlwaysEnabledCatalogerReference(newStreamingGraalVMCataloger()),
		)

	splitModules := src.hasKernelModules
	if splitModules {
		// Linux hosts can carry thousands of *.ko* kernel modules. Cataloging them
		// in a second pass avoids retaining them alongside OS package file lists
		// during overlap resolution, keeping peak heap within the 256 MiB pod budget.
		cfg = cfg.WithPackagesConfig(
			pkgcataloging.DefaultConfig().WithLinuxKernelConfig(kernel.LinuxKernelCatalogerConfig{
				CatalogModules: false,
			}),
		)
	}

	result, err := syft.CreateSBOM(ctx, src, cfg)
	if err != nil {
		return nil, fmt.Errorf("catalog directory: %w", err)
	}

	if !splitModules {
		if closeErr := src.Close(); closeErr != nil {
			return nil, closeErr
		}
		src = nil
		runtime.GC()
		debug.FreeOSMemory()
		pkgCount := result.Artifacts.Packages.PackageCount()
		if err := writeSBOM(ctx, opts.OutputSBOMPath, result, nil, nil); err != nil {
			return nil, err
		}
		return &CatalogStats{PackageCount: pkgCount}, nil
	}

	moduleOwners, err := collectModuleOwners(src.diskResolver, result.Artifacts.Packages)
	if err != nil {
		return nil, fmt.Errorf("collect kernel module owners: %w", err)
	}
	pass1Count := result.Artifacts.Packages.PackageCount()
	var extraCount int
	err = writeSBOM(ctx, opts.OutputSBOMPath, result, moduleOwners, func(ctx context.Context) (*sbom.SBOM, error) {
		modCfg := syft.DefaultCreateSBOMConfig().
			WithTool("syft", protocol.SyftVersion).
			WithParallelism(1).
			WithoutFiles().
			WithRelationshipsConfig(
				cataloging.DefaultRelationshipsConfig().
					WithPackageFileOwnership(false).
					WithPackageFileOwnershipOverlap(false).
					WithExcludeBinaryPackagesWithFileOwnershipOverlap(false),
			).
			WithCatalogerSelection(cataloging.SelectionRequest{
				DefaultNamesOrTags: []string{"linux-kernel-cataloger"},
			})
		modResult, modErr := syft.CreateSBOM(ctx, src, modCfg)
		if closeErr := src.Close(); closeErr != nil {
			src = nil
			return nil, errors.Join(modErr, closeErr)
		}
		src = nil
		if modErr != nil {
			return nil, fmt.Errorf("catalog kernel modules: %w", modErr)
		}
		for _, p := range modResult.Artifacts.Packages.Sorted() {
			if p.Type == syftPkg.LinuxKernelModulePkg {
				extraCount++
			}
		}
		return modResult, nil
	})
	if err != nil {
		return nil, err
	}
	return &CatalogStats{PackageCount: pass1Count + extraCount}, nil
}

func collectModuleOwners(resolver *diskResolver, pkgs *syftPkg.Collection) (map[string][]artifact.ID, error) {
	if pkgs == nil {
		return nil, nil
	}
	// Match the kernel cataloger's evidence paths. Retain ownership claims only
	// for those paths so the OS package file lists can be released before pass two.
	modules, err := resolver.FilesByGlob(
		"**/lib/modules/**/*.ko",
		"**/lib/modules/**/*.ko.gz",
		"**/lib/modules/**/*.ko.xz",
		"**/lib/modules/**/*.ko.zst",
	)
	if err != nil {
		return nil, err
	}
	modulePaths := make(map[string]bool, len(modules))
	for _, module := range modules {
		modulePaths[module.FullNestedPath()] = true
		modulePaths[module.AccessPath] = true
	}
	// Match Syft's ownership overlap exclusions.
	for name := range modulePaths {
		for _, glob := range [...]string{
			syftPkg.ApkDBGlob, syftPkg.DpkgDBGlob, syftPkg.RpmDBGlob,
			"**/rpm/{Packages,Packages.db,rpmdb.sqlite}", "/usr/share/doc/**/copyright",
		} {
			if doublestar.MatchUnvalidated(glob, name) {
				delete(modulePaths, name)
				break
			}
		}
	}
	if len(modulePaths) == 0 {
		return nil, nil
	}

	type owner struct {
		id      artifact.ID
		pkgType syftPkg.Type
	}
	directOwnership := make(map[string]map[syftPkg.Type]struct{})
	symlinkOwners := make(map[string][]owner)
	owners := make(map[string][]artifact.ID)
	for _, p := range pkgs.Sorted() {
		if err := resolver.ctx.Err(); err != nil {
			return nil, err
		}
		fileOwner, ok := p.Metadata.(syftPkg.FileOwner)
		if !ok || withinArchive(p) {
			continue
		}
		id := p.ID()
		for _, ownedPath := range fileOwner.OwnedFiles() {
			if ownedPath == "" {
				continue
			}
			ownedPath = path.Clean(ownedPath)
			if modulePaths[ownedPath] {
				if directOwnership[ownedPath] == nil {
					directOwnership[ownedPath] = make(map[syftPkg.Type]struct{})
				}
				directOwnership[ownedPath][p.Type] = struct{}{}
				owners[ownedPath] = append(owners[ownedPath], id)
			}
			loc, ok := resolver.byPath(resolver.requestPath(ownedPath))
			if ok && loc.RealPath != ownedPath && modulePaths[loc.RealPath] {
				symlinkOwners[loc.RealPath] = append(symlinkOwners[loc.RealPath], owner{id, p.Type})
			}
		}
	}
	for name, candidates := range symlinkOwners {
		for _, candidate := range candidates {
			if _, found := directOwnership[name][candidate.pkgType]; !found {
				owners[name] = append(owners[name], candidate.id)
			}
		}
	}
	return owners, nil
}

func withinArchive(p syftPkg.Package) bool {
	// Syft excludes a package as an owner when all its locations are in archives.
	locations := p.Locations.ToSlice()
	for _, loc := range locations {
		if loc.FileSystemID == "" && !strings.HasPrefix(loc.FullNestedPath(), loc.RealPath+file.ArchivePathSeparator) {
			return false
		}
	}
	return len(locations) > 0
}

type diskSource struct {
	desc source.Description
	*diskResolver
}

var _ source.Source = (*diskSource)(nil)

func newDiskSource(ctx context.Context, opts Options) (*diskSource, error) {
	root, err := canonicalPath(opts.Root)
	if err != nil {
		return nil, fmt.Errorf("resolve root: %w", err)
	}
	base := root
	if opts.BasePath != "" {
		base, err = canonicalPath(opts.BasePath)
		if err != nil {
			return nil, fmt.Errorf("resolve base: %w", err)
		}
	}
	name := opts.Root
	if root != base {
		name, err = filepath.Rel(base, root)
		if err != nil {
			return nil, fmt.Errorf("name directory source: %w", err)
		}
	}

	excludes, err := normalizeExcludes(opts.Excludes)
	if err != nil {
		return nil, err
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open catalog root: %w", err)
	}
	tmp, err := os.MkdirTemp(opts.TempDir, "recense-catalog-")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("create catalog indexes directory: %w", err), rootFS.Close())
	}
	cleanTmp, err := canonicalPath(tmp)
	if err != nil {
		return nil, errors.Join(err, rootFS.Close(), os.RemoveAll(tmp))
	}
	r := &diskResolver{
		ctx: ctx, fs: rootFS, root: root, base: base, tmp: cleanTmp,
		excludes: excludes, dirLinks: make(map[string][]string),
	}
	if err := r.buildIndexes(); err != nil {
		return nil, errors.Join(err, r.Close())
	}

	id := sha256.Sum256([]byte(filepath.Clean(name)))
	return &diskSource{
		desc: source.Description{
			ID:       fmt.Sprintf("%x", id),
			Name:     filepath.ToSlash(name),
			Metadata: source.DirectoryMetadata{Path: opts.Root, Base: base},
		},
		diskResolver: r,
	}, nil
}

func canonicalPath(name string) (string, error) {
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(resolved)
	return filepath.ToSlash(abs), err
}

func (s *diskSource) ID() artifact.ID { return artifact.ID(s.desc.ID) }

func (s *diskSource) Describe() source.Description { return s.desc }

func (s *diskSource) FileResolver(source.Scope) (file.Resolver, error) {
	return s.diskResolver, nil
}

func (r *diskResolver) Close() error {
	var fsErr, tmpErr error
	if r.fs != nil {
		fsErr = r.fs.Close()
		r.fs = nil
	}
	if r.tmp != "" {
		tmpErr = os.RemoveAll(r.tmp)
		r.tmp = ""
	}
	r.dirLinks = nil
	r.excludes = nil
	return errors.Join(fsErr, tmpErr)
}
