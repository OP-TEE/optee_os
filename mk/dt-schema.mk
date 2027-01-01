# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
# The device tree checks of Linux, with the bindings of the Linux tree in
# LINUX_PATH and those in core/devicetree/bindings:
# - "make dt_binding_check" checks the bindings in core/devicetree/bindings
#   and their examples,
# - "make dtbs_check" checks the device trees in DTS_FILES, named as in
#   CFG_EMBED_DTB_SOURCE_FILE, by default the one that the platform embeds,
#   and the coding style of their sources.
# They work as in Linux: they print what they find on the error output and
# go on, DT_SCHEMA_FILES limits them to the bindings whose path contains one
# of its ':'-separated strings, DT_CHECKER_FLAGS gives the flags of
# dt-validate, and W=1 and W=2 add the dtc checks of the Linux W=1 and W=2
# builds. They need yamllint, dt-schema as recent as the Linux bindings ask
# for, and the scripts/dtc directory of the Linux tree. Building OP-TEE
# needs none of them. dt-schema and yamllint are Python packages: install
# them in a virtual environment, as the CI job does, and put its bin
# directory in PATH. pip builds pylibfdt, which dt-schema needs, so it
# needs the Python headers (python3-dev on Debian and Ubuntu):
#   python3 -m venv /path/to/venv
#   /path/to/venv/bin/pip install dtschema yamllint
#   PATH=/path/to/venv/bin:$PATH make LINUX_PATH=/path/to/linux dtbs_check

dt-find = $(sort $(shell find $1 -name '$2' 2>/dev/null))
dt-bindings-dir := core/devicetree/bindings
dt-dts-dir := core/arch/$(ARCH)/dts
dt-dtbs-out-dir := $(out-dir)/dtbs-check
dt-schema-json := $(out-dir)/$(dt-bindings-dir)/processed-schema.json

# Only clean and the checks need the lists, so a build doesn't search for them
ifneq ($(filter clean dt_binding_check dtbs_check,$(MAKECMDGOALS)),)
dt-all-bindings := $(call dt-find,$(dt-bindings-dir),*.yaml)
dt-all-examples := $(patsubst %.yaml,$(out-dir)/%.example.dtb, \
		     $(dt-all-bindings))
dt-all-dtbs := $(patsubst $(dt-dts-dir)/%.dts,$(dt-dtbs-out-dir)/%.dtb, \
		 $(call dt-find,$(dt-dts-dir),*.dts))
cleanfiles += $(dt-schema-json) $(dt-schema-json).log $(dt-all-examples) \
	      $(dt-all-examples:.dtb=.dts) $(dt-all-examples:.dtb=.pre.dts) \
	      $(dt-all-dtbs) $(dt-all-dtbs:.dtb=.pre.dts) \
	      $(dt-all-dtbs:.dtb=.pre.dts.d)
endif

ifneq ($(filter dt_binding_check dtbs_check,$(MAKECMDGOALS)),)
dt-linux-bindings := $(LINUX_PATH)/Documentation/devicetree/bindings
ifeq ($(wildcard $(dt-linux-bindings)),)
$(error Set LINUX_PATH to a Linux tree, for its device tree bindings)
endif

# As Linux does, require the oldest dt-schema that its bindings work with
dt-schema-min := $(shell sed -n 's/^DT_SCHEMA_MIN_VERSION *= *//p' \
		   $(dt-linux-bindings)/Makefile)
ifeq ($(dt-schema-min),)
$(error No DT_SCHEMA_MIN_VERSION in $(dt-linux-bindings)/Makefile)
endif
dt-schema-version := $(shell dt-doc-validate --version 2>/dev/null)
ifneq ($(shell printf '%s\n' $(dt-schema-min) $(or $(dt-schema-version),0) | \
	       sort -Vc 2>/dev/null && echo ok),ok)
$(error dt-schema $(dt-schema-min) or newer is needed, found \
	$(or $(dt-schema-version),none), see the top of this file)
endif

ifeq ($(DT_SCHEMA_FILES),)
dt-bindings := $(dt-all-bindings)
else
dt-bindings := $(shell printf '%s\n' $(dt-all-bindings) | \
		 grep -F -e "$(subst :," -e ",$(DT_SCHEMA_FILES))")
endif
dt-examples := $(patsubst %.yaml,$(out-dir)/%.example.dtb, \
		 $(shell grep -l '^examples:' /dev/null $(dt-bindings)))
DT_CHECKER_FLAGS ?= $(if $(DT_SCHEMA_FILES),-l $(DT_SCHEMA_FILES),-m)

DTS_FILES ?= $(if $(filter y,$(CFG_EMBED_DTB)),$(CFG_EMBED_DTB_SOURCE_FILE))
ifneq ($(filter dtbs_check,$(MAKECMDGOALS)),)
ifeq ($(DTS_FILES),)
$(error dtbs_check: the platform embeds no device tree, set DTS_FILES)
endif
endif

# The device trees are preprocessed with the cpp flags of Linux, but by the
# preprocessor of the build, which is always there, and compiled with the
# dtc flags of the Linux dt_binding_check for the examples and of its
# dtbs_check for the others
dt-cpp := $(CPPcore) -nostdinc -Icore/include -undef -D__DTS__ \
	  -x assembler-with-cpp
dt-example-dtc := $(DTC) -I dts -O dtb -Wno-avoid_unnecessary_addr_size \
		  -Wno-unique_unit_address -Wunique_unit_address_if_enabled
# As in Linux, W only counts when given on the command line
ifeq ($(origin W),command line)
dt-extra-warn := $(W)
endif
dt-dtbs-dtc := $(DTC) -I dts -O dtb -Wno-unique_unit_address
ifeq ($(findstring 1,$(dt-extra-warn)),)
dt-dtbs-dtc += -Wno-unit_address_vs_reg -Wno-avoid_unnecessary_addr_size \
	       -Wno-alias_paths -Wno-simple_bus_reg
# dtc has the interrupt_map check from version 1.7
dt-dtbs-dtc += $(shell $(DTC) -Wno-interrupt_map -v >/dev/null 2>&1 && \
		 echo -Wno-interrupt_map)
else
dt-dtbs-dtc += -Wunique_unit_address_if_enabled
endif
ifneq ($(findstring 2,$(dt-extra-warn)),)
dt-dtbs-dtc += -Wnode_name_chars_strict -Wproperty_name_chars_strict \
	       -Wunique_unit_address
endif

# dt-mk-schema keeps the first definition of a $id and ignores the later
# ones, with a warning: the OP-TEE bindings come first, so that they prevail
# over those of Linux that have the same $id. That warning is expected for a
# Linux file, so it is listed on the standard output, the other ones stay on
# the error output.
dt-shadowed := ^$(abspath $(dt-linux-bindings))/.*: warning: ignoring duplicate

$(dt-schema-json): $(call dt-find,$(dt-linux-bindings),*.yaml) \
		   $(dt-all-bindings)
	@$(cmd-echo-silent) '  SCHEMA  $@'
	$(q)mkdir -p $(dir $@)
	$(q)dt-mk-schema -j -o $@ $(dt-bindings-dir) $(dt-linux-bindings) \
		2> $@.log; ret=$$?; \
		grep -e '$(dt-shadowed)' $@.log | sed 's/^/  SHADOW  /'; \
		grep -v -e '$(dt-shadowed)' $@.log >&2; \
		rm -f $@.log; exit $$ret

$(out-dir)/$(dt-bindings-dir)/%.example.dtb: $(dt-bindings-dir)/%.yaml \
					      $(dt-schema-json) FORCE
	@$(cmd-echo-silent) '  DTEX    $(@:.dtb=.dts)'
	$(q)mkdir -p $(dir $@)
	$(q)dt-extract-example $< > $(@:.dtb=.dts)
	@$(cmd-echo-silent) '  DTC [C] $@'
	$(q)$(dt-cpp) -o $(@:.dtb=.pre.dts) $(@:.dtb=.dts)
	$(q)$(dt-example-dtc) -o $@ $(@:.dtb=.pre.dts)
	$(q)dt-validate $(DT_CHECKER_FLAGS) -s $(dt-schema-json) $@ || true

$(dt-dtbs-out-dir)/%.dtb: $(dt-dts-dir)/%.dts $(dt-schema-json) FORCE
	@$(cmd-echo-silent) '  DTC [C] $@'
	$(q)mkdir -p $(dir $@)
	$(q)$(dt-cpp) -MD -MF $(@:.dtb=.pre.dts.d) -o $(@:.dtb=.pre.dts) $<
	$(q)$(dt-dtbs-dtc) -o $@ $(@:.dtb=.pre.dts)
	$(q)dt-validate $(DT_CHECKER_FLAGS) -s $(dt-schema-json) $@ || true

.PHONY: dt_binding_check
dt_binding_check: $(dt-schema-json) $(dt-examples)
ifneq ($(dt-bindings),)
	@$(cmd-echo-silent) '  LINT    $(dt-bindings-dir)'
	$(q)yamllint -f parsable -c $(dt-linux-bindings)/.yamllint \
		$(dt-bindings) >&2 || true
	@$(cmd-echo-silent) '  CHKDT   $(dt-bindings-dir)'
	$(q)dt-doc-validate -u $(dt-linux-bindings) $(dt-bindings) || true
	@$(cmd-echo-silent) '  STYLE   $(dt-bindings-dir)'
	$(q)$(PYTHON3) $(LINUX_PATH)/scripts/dtc/dt-check-style \
		$(dt-bindings) || true
endif

dt-dtbs := $(patsubst %.dts,$(dt-dtbs-out-dir)/%.dtb,$(DTS_FILES))
# The device trees and the files they include, once preprocessed
dt-dts-sources = $(sort $(filter %.dts %.dtsi, \
		   $(shell cat $(dt-dtbs:.dtb=.pre.dts.d))))

# Linux asks new device tree code to pass the relaxed mode of dt-check-style
.PHONY: dtbs_check
dtbs_check: $(dt-dtbs)
	@$(cmd-echo-silent) '  STYLE   $(dt-dts-dir)'
	$(q)$(PYTHON3) $(LINUX_PATH)/scripts/dtc/dt-check-style \
		$(dt-dts-sources) || true
endif
