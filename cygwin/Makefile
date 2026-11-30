#
# ms-nfs41-client/cygwin/Makefile
#
# Simple (Cygwin) Makfile for quick&dirty nfsclientdaemon.exe testing
#
# Written by Roland Mainz <roland.mainz@nrubsig.org>
#

SHELL := /bin/bash

CYGWIN_MAKEFILE_DIR := $(shell dirname $(realpath $(firstword $(MAKEFILE_LIST))))
PROJECT_BASEDIR_DIR := $(shell dirname $(realpath $(CYGWIN_MAKEFILE_DIR)/))

DESTDIR:=$(PROJECT_BASEDIR_DIR)/destdir

VS_BUILD_DIR_I686:=$(PROJECT_BASEDIR_DIR)/build.vc19/Debug/
VS_BUILD_DIR_X64:=$(PROJECT_BASEDIR_DIR)/build.vc19/x64/Debug/
VS_BUILD_DIR_ARM64:=$(PROJECT_BASEDIR_DIR)/build.vc19/ARM64/Debug/
#VS_BUILD_DIR_I686:=$(PROJECT_BASEDIR_DIR)/build.vc19/Release/
#VS_BUILD_DIR_X64:=$(PROJECT_BASEDIR_DIR)/build.vc19/x64/Release/
#VS_BUILD_DIR_ARM64:=$(PROJECT_BASEDIR_DIR)/build.vc19/ARM64/Release/


# trigger "build_testutils" target when these binaries are needed
$(PROJECT_BASEDIR_DIR)/tests/ea/nfs_ea.exe \
	$(PROJECT_BASEDIR_DIR)/tests/catdbgprint/catdbgprint.exe \
	$(PROJECT_BASEDIR_DIR)/tests/lssparse/lssparse.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winfsinfo1/winfsinfo.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winbindfilterutil/winbindfilterutil.exe \
	$(PROJECT_BASEDIR_DIR)/tests/filemmaptests/qsortonmmapedfile1.exe \
	$(PROJECT_BASEDIR_DIR)/tests/lockincfile1/lockincfile1.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winclonefile/winclonefile.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winoffloadcopyfile/winoffloadcopyfile.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winstreamsutil/winstreamsutil.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winrunassystem/winrunassystem.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winsg/winsg.exe: build_testutils

#
# build the code
#
build_x86_64bit_release:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:Build  -p:Configuration=Release -p:Platform=x64 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_x86_64bit_debug:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:Build  -p:Configuration=Debug -p:Platform=x64 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_x86_32bit_release:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:Build  -p:Configuration=Release -p:Platform=x86 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_x86_32bit_debug:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:Build  -p:Configuration=Debug -p:Platform=x86 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_x86_32bit_release_clientutils:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:nfs41_np,nfs_mount  -p:Configuration=Release -p:Platform=x86 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_x86_32bit_debug_clientutils:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:nfs41_np,nfs_mount  -p:Configuration=Debug -p:Platform=x86 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_arm_64bit_release:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:Build  -p:Configuration=Release -p:Platform=ARM64 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_arm_64bit_debug:
	@printf '#\n# PATH is %q\n#\n' '$(PATH)'
	which MSBuild.exe
	MSBuild.exe '$(shell cygpath -w "$(PROJECT_BASEDIR_DIR)/build.vc19/nfs41-client.sln")' -t:Build  -p:Configuration=Debug -p:Platform=ARM64 /p:CERTIFICATE_THUMBPRINT=$$CERTIFICATE_THUMBPRINT

build_testutils:
	(cd "$(PROJECT_BASEDIR_DIR)/tests/catdbgprint" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/ea" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/lssparse" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winfsinfo1" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winbindfilterutil" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/filemmaptests" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/lockincfile1" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winclonefile" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winoffloadcopyfile" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winstreamsutil" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winrunassystem" && make all)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winsg" && make all)

build: build_x86_32bit_release build_x86_32bit_debug build_x86_64bit_release build_x86_64bit_debug build_arm_64bit_release build_arm_64bit_debug build_testutils
	sync

# 32bit kernel only build, for Windows <= 10/32bit
# - BUG: ARM64 build not working yet
build32: \
	build_x86_32bit_release \
	build_x86_32bit_debug \
	build_testutils
	sync

# 64bit kernel only build, for Visual Studio 2022 build
# - VS2022 no longe supports building 32bit kernel modules
# - we need 32bit nfs_mount.exe for testing
# - we need 32bit nfs41_np.dll to support 32bit applications on 64bit machines
# - BUG: ARM64 build not working yet
build64: \
	build_x86_32bit_release_clientutils \
	build_x86_32bit_debug_clientutils \
	build_x86_64bit_release \
	build_x86_64bit_debug \
	build_arm_64bit_release \
	build_arm_64bit_debug \
	build_testutils
	sync

#
# clean target
#
clean:
	rm -vRf $$(find "$(PROJECT_BASEDIR_DIR)/build.vc19" -name Debug -o -name Release)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/catdbgprint" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/ea" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/lssparse" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winfsinfo1" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winbindfilterutil" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/filemmaptests" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/lockincfile1" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winclonefile" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winoffloadcopyfile" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winstreamsutil" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winrunassystem" && make clean)
	(cd "$(PROJECT_BASEDIR_DIR)/tests/winsg" && make clean)

installdest_util: \
	$(PROJECT_BASEDIR_DIR)/nfs41rdr.inf \
	$(PROJECT_BASEDIR_DIR)/etc_netconfig \
	$(PROJECT_BASEDIR_DIR)/tests/catdbgprint/catdbgprint.exe \
	$(PROJECT_BASEDIR_DIR)/tests/ea/nfs_ea.exe \
	$(PROJECT_BASEDIR_DIR)/tests/lssparse/lssparse.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winfsinfo1/winfsinfo.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winbindfilterutil/winbindfilterutil.exe \
	$(PROJECT_BASEDIR_DIR)/tests/filemmaptests/qsortonmmapedfile1.exe \
	$(PROJECT_BASEDIR_DIR)/tests/lockincfile1/lockincfile1.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winclonefile/winclonefile.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winoffloadcopyfile/winoffloadcopyfile.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winstreamsutil/winstreamsutil.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winrunassystem/winrunassystem.exe \
	$(PROJECT_BASEDIR_DIR)/tests/winsg/winsg.exe \
	$(CYGWIN_MAKEFILE_DIR)/devel/msnfs41client.bash

installdest32: \
	$(VS_BUILD_DIR_I686)/nfsclientdaemon.exe \
	$(VS_BUILD_DIR_I686)/nfs_mount.exe \
	$(VS_BUILD_DIR_I686)/nfs_install.exe \
	$(VS_BUILD_DIR_I686)/nfsclientdctl.exe \
	$(VS_BUILD_DIR_I686)/nfs41_driver.sys \
	$(VS_BUILD_DIR_I686)/libtirpc.dll \
	$(VS_BUILD_DIR_I686)/nfs41_np.dll \
	# installdest 32bit Windows
	make -f $(CYGWIN_MAKEFILE_DIR)/Makefile.install \
		installdest \
		VS_BUILD_DIR_I686="$(VS_BUILD_DIR_I686)" \
		VS_BUILD_DIR_X64="" \
		VS_BUILD_DIR_ARM64=""

# installdest64: 32bit nfs41_np.dll is required to support 32bit
# apps on 64bit Windows
installdest64: \
	$(VS_BUILD_DIR_X64)/nfsclientdaemon.exe \
	$(VS_BUILD_DIR_X64)/nfs_mount.exe \
	$(VS_BUILD_DIR_X64)/nfs_install.exe \
	$(VS_BUILD_DIR_X64)/nfsclientdctl.exe \
	$(VS_BUILD_DIR_X64)/nfs41_driver.sys \
	$(VS_BUILD_DIR_X64)/libtirpc.dll \
	$(VS_BUILD_DIR_X64)/nfs41_np.dll \
	$(VS_BUILD_DIR_ARM64)/nfsclientdaemon.exe \
	$(VS_BUILD_DIR_ARM64)/nfs_mount.exe \
	$(VS_BUILD_DIR_ARM64)/nfs_install.exe \
	$(VS_BUILD_DIR_ARM64)/nfsclientdctl.exe \
	$(VS_BUILD_DIR_ARM64)/nfs41_driver.sys \
	$(VS_BUILD_DIR_ARM64)/libtirpc.dll \
	$(VS_BUILD_DIR_ARM64)/nfs41_np.dll \
	$(VS_BUILD_DIR_I686)/nfs41_np.dll \
	# installdest 64bit Windows
	make -f $(CYGWIN_MAKEFILE_DIR)/Makefile.install \
		installdest \
		VS_BUILD_DIR_I686="$(VS_BUILD_DIR_I686)" \
		VS_BUILD_DIR_X64="$(VS_BUILD_DIR_X64)" \
		VS_BUILD_DIR_ARM64="$(VS_BUILD_DIR_ARM64)"

# installdest: we need a .WAIT here becase Makefile.install uses git commands
# to create a git bundle, and the commands do not like to run
# in parallel
installdest: installdest_util installdest32 .WAIT installdest64

bintarball: \
	installdest \
	$(PROJECT_BASEDIR_DIR)/README.txt \
	$(PROJECT_BASEDIR_DIR)/README.html \
	$(PROJECT_BASEDIR_DIR)/README.md
	set -o errexit ; set -o xtrace ; \
	base_filename="msnfs41client_cygwin_64bit32bit_binaries_$$(date +%Y%m%d_%Hh%Mm)_git$$(git rev-parse --short HEAD)" ; \
	( \
	cd "$(DESTDIR)" && \
	tar -cvvf - \
		--owner=SYSTEM:18 \
		--group=SYSTEM:18 \
		sbin bin usr lib etc \
		| \
			bzip2 -9 >"$${base_filename}.tar.bz2" ; \
	archive_sha256hash="$$(openssl sha256 -r "$${base_filename}.tar.bz2" | while read a dummy ; do printf "%s\n" "$$a" ; done)" ; \
		sed -E <"../README.txt" \
			-e "s/\\$$\{bintarball.base_filename\}/$${base_filename}/g" \
			-e "s/\\$$\{bintarball.archive_sha256hash\}/$${archive_sha256hash}/g" >"$${base_filename}.readme" ; \
		sed -E <"../README.html" \
			-e "s/\\$$\{bintarball.base_filename\}/$${base_filename}/g" \
			-e "s/\\$$\{bintarball.archive_sha256hash\}/$${archive_sha256hash}/g" >"$${base_filename}.html" \
	) ; \
	printf "\n#\n# 32bit+64bit tarball is ready now\n#\n" ; \
	ls -l "$(DESTDIR)/$${base_filename}.tar.bz2" ; \
	ls -l "$(DESTDIR)/$${base_filename}.readme" ; \
	ls -l "$(DESTDIR)/$${base_filename}.html"
	sync

bintarball32: \
	installdest32 \
	$(PROJECT_BASEDIR_DIR)/README.txt \
	$(PROJECT_BASEDIR_DIR)/README.html \
	$(PROJECT_BASEDIR_DIR)/README.md
	set -o errexit ; set -o xtrace ; \
	base_filename="msnfs41client_cygwin_32bit_binaries_$$(date +%Y%m%d_%Hh%Mm)_git$$(git rev-parse --short HEAD)" ; \
	( \
	cd "$(DESTDIR)" && \
	tar -cvvf - \
		--owner=SYSTEM:18 \
		--group=SYSTEM:18 \
		sbin bin usr lib etc \
		| \
			bzip2 -9 >"$${base_filename}.tar.bz2" ; \
	archive_sha256hash="$$(openssl sha256 -r "$${base_filename}.tar.bz2" | while read a dummy ; do printf "%s\n" "$$a" ; done)" ; \
		sed -E <"../README.txt" \
			-e "s/\\$$\{bintarball.base_filename\}/$${base_filename}/g" \
			-e "s/\\$$\{bintarball.archive_sha256hash\}/$${archive_sha256hash}/g" >"$${base_filename}.readme" ; \
		sed -E <"../README.html" \
			-e "s/\\$$\{bintarball.base_filename\}/$${base_filename}/g" \
			-e "s/\\$$\{bintarball.archive_sha256hash\}/$${archive_sha256hash}/g" >"$${base_filename}.html" \
	) ; \
	printf "\n#\n# 32bit-only tarball is ready now\n#\n" ; \
	ls -l "$(DESTDIR)/$${base_filename}.tar.bz2" ; \
	ls -l "$(DESTDIR)/$${base_filename}.readme" ; \
	ls -l "$(DESTDIR)/$${base_filename}.html"
	sync

bintarball64: \
	installdest64 \
	$(PROJECT_BASEDIR_DIR)/README.txt \
	$(PROJECT_BASEDIR_DIR)/README.html \
	$(PROJECT_BASEDIR_DIR)/README.md
	set -o errexit ; set -o xtrace ; \
	base_filename="msnfs41client_cygwin_64bit_binaries_$$(date +%Y%m%d_%Hh%Mm)_git$$(git rev-parse --short HEAD)" ; \
	( \
	cd "$(DESTDIR)" && \
	tar -cvvf - \
		--owner=SYSTEM:18 \
		--group=SYSTEM:18 \
		sbin bin usr lib etc \
		| \
			bzip2 -9 >"$${base_filename}.tar.bz2" ; \
	archive_sha256hash="$$(openssl sha256 -r "$${base_filename}.tar.bz2" | while read a dummy ; do printf "%s\n" "$$a" ; done)" ; \
		sed -E <"../README.txt" \
			-e "s/\\$$\{bintarball.base_filename\}/$${base_filename}/g" \
			-e "s/\\$$\{bintarball.archive_sha256hash\}/$${archive_sha256hash}/g" >"$${base_filename}.readme" ; \
		sed -E <"../README.html" \
			-e "s/\\$$\{bintarball.base_filename\}/$${base_filename}/g" \
			-e "s/\\$$\{bintarball.archive_sha256hash\}/$${archive_sha256hash}/g" >"$${base_filename}.html" \
	) ; \
	printf "\n#\n# 64bit-only tarball is ready now\n#\n" ; \
	ls -l "$(DESTDIR)/$${base_filename}.tar.bz2" ; \
	ls -l "$(DESTDIR)/$${base_filename}.readme" ; \
	ls -l "$(DESTDIR)/$${base_filename}.html"
	sync

$(PROJECT_BASEDIR_DIR)/README.html: $(PROJECT_BASEDIR_DIR)/docs/README.xml
	xsltproc \
		-xinclude \
		-o "$(PROJECT_BASEDIR_DIR)/README.html" \
		/usr/share/sgml/docbook/xsl-ns-stylesheets/xhtml-1_1/docbook.xsl \
		$(PROJECT_BASEDIR_DIR)/docs/README.xml

# README.md rule is not part of the default build as Cygwin does not have a pandoc package
# (note: pandoc 2.9 requires --table-of-contents without arguments)
$(PROJECT_BASEDIR_DIR)/README.md: $(PROJECT_BASEDIR_DIR)/docs/README.xml
	pandoc \
		-f docbook \
		-t gfm \
		--table-of-contents \
		-s "$$(cygpath -w "$(PROJECT_BASEDIR_DIR)/docs/README.xml")" \
		-o "$$(cygpath -w "$(PROJECT_BASEDIR_DIR)/README.md")"
	# make sure we always use UNIX line endings
	dos2unix "$(PROJECT_BASEDIR_DIR)/README.md"
	# Remove bogus -x flag set by Windows PanDoc
	chmod a-x "$(PROJECT_BASEDIR_DIR)/README.md"

$(PROJECT_BASEDIR_DIR)/README.txt: $(PROJECT_BASEDIR_DIR)/README.html
	w3m \
		-O UTF8 \
		-graph \
		-cols 80 \
		-dump \
		"README.html" >"$(PROJECT_BASEDIR_DIR)/README.txt"

#
# clean destdir/, but only if nfsclientdaemon*.exe does not use it right now
#
cleandest:
	@if [[ "$$(ps -ef)" =~ "$(DESTDIR)" ]] ; then \
		printf 'DIR %q is in use by a process\n' "$DESTDIR" 1>&2 ; \
		exit 1 ; \
	fi
	rm -rvf "$(DESTDIR)"

# EOF.
