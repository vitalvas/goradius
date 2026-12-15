package goradius

import (
	"fmt"
	"strings"
	"sync"
)

// Dictionary provides fast lookup for RADIUS attributes.
// It is safe for concurrent reads after initialization is complete.
// All Add* methods acquire write locks and should be called during initialization only.
type Dictionary struct {
	mu sync.RWMutex

	// Standard attributes indices
	standardByID   map[uint32]*AttributeDefinition
	standardByName map[string]*AttributeDefinition

	// Vendor metadata (VendorDefinition.Name is for documentation only)
	vendorByID map[uint32]*VendorDefinition

	// Vendor attributes by ID (nested maps - zero string allocation on lookup)
	vendorAttrByID map[uint32]map[uint32]*AttributeDefinition // vendorID -> attrID -> attr

	// Unified attribute lookup by name (standard + vendor attributes)
	// Vendor attribute names are globally unique, enforced in AddVendor
	allAttrByName map[string]*AttributeDefinition

	// Reverse lookup: attribute name -> vendor ID (for vendor attributes only)
	// This enables O(1) vendor lookup instead of O(n*m) iteration
	attrNameToVendorID map[string]uint32

	// childParentByName maps a container child's globally-unique name to its
	// parent (top-level) attribute. This lets the flat packet interface address
	// struct/tlv/evs members by their own name without nesting.
	childParentByName map[string]*AttributeDefinition

	// evsByKey holds every Extended-Vendor-Specific definition. RFC 6929
	// Section 4 identifies an EVS attribute by Type.Extended-Type.Vendor-Id.Vendor-Type,
	// so several vendors share one packed ID.
	evsByKey map[evsKey]*AttributeDefinition
}

type evsKey struct {
	id         uint32
	vendorID   uint32
	vendorType uint8
}

// childParent resolves a flat child name to its parent attribute definition.
func (d *Dictionary) childParent(name string) (*AttributeDefinition, bool) {
	d.mu.RLock()
	parent, ok := d.childParentByName[name]
	d.mu.RUnlock()
	return parent, ok
}

// NewDictionary creates a new empty dictionary with fast lookup indices
func NewDictionary() *Dictionary {
	return &Dictionary{
		standardByID:       make(map[uint32]*AttributeDefinition),
		standardByName:     make(map[string]*AttributeDefinition),
		vendorByID:         make(map[uint32]*VendorDefinition),
		vendorAttrByID:     make(map[uint32]map[uint32]*AttributeDefinition),
		allAttrByName:      make(map[string]*AttributeDefinition),
		attrNameToVendorID: make(map[string]uint32),
		childParentByName:  make(map[string]*AttributeDefinition),
		evsByKey:           make(map[evsKey]*AttributeDefinition),
	}
}

// indexChildren records every child (recursively) of a top-level attribute in
// childParentByName, pointing at the top-level parent so flat child names
// resolve to the attribute that owns them.
func (d *Dictionary) indexChildren(top *AttributeDefinition) {
	var walk func(attr *AttributeDefinition)
	walk = func(attr *AttributeDefinition) {
		for _, child := range attr.Children {
			d.childParentByName[child.Name] = top
			walk(child)
		}
	}
	walk(top)
}

// validateAttributeDefinition validates that attribute names and value keys are lowercase,
// that every attribute carries a non-zero ID, and recursively validates child
// attributes, rejecting duplicate child IDs within a parent. allowZeroID is true
// only for children of a union member, whose ID is a key value (0 is valid).
func validateAttributeDefinition(attr *AttributeDefinition, allowZeroID bool) error {
	if attr == nil {
		return fmt.Errorf("nil attribute definition")
	}
	if attr.Name == "" {
		return fmt.Errorf("attribute name must not be empty")
	}
	if attr.Name != strings.ToLower(attr.Name) {
		return fmt.Errorf("attribute name %q must be lowercase", attr.Name)
	}

	// ID is required: RADIUS attribute types and vendor sub-types are 1-255, and
	// struct/tlv/evs children use a 1-based index. A zero ID is the unset zero
	// value and is rejected, except for union variants keyed by value 0.
	if attr.ID == 0 && !allowZeroID {
		return fmt.Errorf("attribute %q has no ID (ID is required and must be non-zero)", attr.Name)
	}

	for key := range attr.Values {
		if key != strings.ToLower(key) {
			return fmt.Errorf("attribute %q value key %q must be lowercase", attr.Name, key)
		}
	}

	// Children of a union member are keyed by their ID as a value (0 is valid);
	// all other children use a non-zero 1-based or sub-type ID.
	childAllowZero := attr.DataType == DataTypeUnion

	// Every child must carry a unique ID within its parent. For tlv/evs
	// children the ID is the on-wire sub-type; for struct members it is the
	// 1-based positional index. A missing ID (the zero value) collides and is
	// rejected, which guards against definitions that forget to set it.
	seenChildIDs := make(map[uint32]string, len(attr.Children))
	seenChildNames := make(map[string]struct{}, len(attr.Children))
	for _, child := range attr.Children {
		if child == nil {
			return fmt.Errorf("attribute %q has a nil child definition", attr.Name)
		}
		if existing, exists := seenChildIDs[child.ID]; exists {
			return fmt.Errorf("attribute %q has duplicate child ID %d: %q and %q", attr.Name, child.ID, existing, child.Name)
		}
		seenChildIDs[child.ID] = child.Name

		if _, exists := seenChildNames[child.Name]; exists {
			return fmt.Errorf("attribute %q has duplicate child name %q", attr.Name, child.Name)
		}
		seenChildNames[child.Name] = struct{}{}

		if err := validateAttributeDefinition(child, childAllowZero); err != nil {
			return err
		}
	}

	return nil
}

// validateBatch validates a batch of attribute definitions before insertion:
// each definition must be valid, must not conflict with an already-registered
// attribute name, and must not duplicate a name or ID within the batch itself.
// Every attribute name must be globally flat-unique, including nested children
// (struct members and tlv/evs sub-attributes), so a child name cannot shadow a
// top-level attribute or another parent's child, in either registration order.
// With multiEVS, EVS definitions may share an ID with each other; the caller
// then checks them by (ID, VendorID, VendorType).
func validateBatch(attrs []*AttributeDefinition, existingByName, existingChildren map[string]*AttributeDefinition, multiEVS bool) error {
	seenNames := make(map[string]struct{}, len(attrs))
	seenIDs := make(map[uint32]bool, len(attrs)) // ID -> seen only as EVS

	// checkName enforces flat name uniqueness for an attribute and, recursively,
	// its children against the already-registered top-level names, the
	// already-registered container child names, and this batch.
	checkName := func(name string) error {
		if _, exists := existingByName[name]; exists {
			return fmt.Errorf("duplicate attribute name %q: already exists", name)
		}
		if parent, exists := existingChildren[name]; exists {
			return fmt.Errorf("duplicate attribute name %q: already a child of %q", name, parent.Name)
		}
		if _, exists := seenNames[name]; exists {
			return fmt.Errorf("duplicate attribute name %q within batch", name)
		}
		seenNames[name] = struct{}{}
		return nil
	}

	var checkChildrenNames func(attr *AttributeDefinition) error
	checkChildrenNames = func(attr *AttributeDefinition) error {
		for _, child := range attr.Children {
			if err := checkName(child.Name); err != nil {
				return err
			}
			if err := checkChildrenNames(child); err != nil {
				return err
			}
		}
		return nil
	}

	for _, attr := range attrs {
		if err := validateAttributeDefinition(attr, false); err != nil {
			return err
		}

		if err := checkName(attr.Name); err != nil {
			return err
		}
		if err := checkChildrenNames(attr); err != nil {
			return err
		}

		evs := multiEVS && attr.DataType == DataTypeEVS
		if prevEVS, exists := seenIDs[attr.ID]; exists && (!prevEVS || !evs) {
			return fmt.Errorf("duplicate attribute ID %d within batch", attr.ID)
		}
		seenIDs[attr.ID] = evs
	}

	return nil
}

// AddStandardAttributes adds standard RFC attributes to the dictionary.
// Returns an error if any attribute name conflicts with existing standard or vendor attributes.
// Attribute names and value keys must be lowercase only.
func (d *Dictionary) AddStandardAttributes(attrs []*AttributeDefinition) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := validateBatch(attrs, d.allAttrByName, d.childParentByName, true); err != nil {
		return err
	}
	for _, attr := range attrs {
		if attr.Extended {
			baseType := attr.ExtendedBaseType()
			extendedType := attr.ExtendedType()
			if !IsExtendedBaseType(baseType) || extendedType == 0 {
				return fmt.Errorf("extended attribute %q has invalid packed ID %d", attr.Name, attr.ID)
			}
			if attr.DataType == DataTypeEVS && extendedType != EVSExtendedType {
				return fmt.Errorf("EVS attribute %q must use extended type %d", attr.Name, EVSExtendedType)
			}
		} else {
			if attr.ID > 255 {
				return fmt.Errorf("standard attribute %q ID %d exceeds the one-octet type field", attr.Name, attr.ID)
			}
			if attr.DataType == DataTypeEVS {
				return fmt.Errorf("EVS attribute %q must be marked extended", attr.Name)
			}
		}
	}

	if err := d.checkStandardIDs(attrs); err != nil {
		return err
	}

	// All checks passed, add the attributes
	for _, attr := range attrs {
		if attr.DataType == DataTypeEVS {
			d.evsByKey[evsKey{attr.ID, attr.VendorID, attr.VendorType}] = attr
		}
		// LookupStandardByID keeps returning the first EVS definition of a packed
		// ID, except that a vendor definition takes over from the catch-all
		if prev, exists := d.standardByID[attr.ID]; !exists || (isEVSCatchAll(prev) && attr.VendorID != 0) {
			d.standardByID[attr.ID] = attr
		}
		d.standardByName[attr.Name] = attr
		d.allAttrByName[attr.Name] = attr
		d.indexChildren(attr)
	}

	return nil
}

// checkStandardIDs enforces global ID uniqueness across standard attributes so
// a second call cannot silently overwrite an already-registered attribute ID.
// EVS definitions are unique by (ID, VendorID, VendorType) instead.
func (d *Dictionary) checkStandardIDs(attrs []*AttributeDefinition) error {
	batchEVS := make(map[evsKey]*AttributeDefinition)
	for _, attr := range attrs {
		prev, dup := d.standardByID[attr.ID]
		if dup && (attr.DataType != DataTypeEVS || prev.DataType != DataTypeEVS) {
			return fmt.Errorf("duplicate standard attribute ID %d: %q and %q", attr.ID, prev.Name, attr.Name)
		}
		if attr.DataType != DataTypeEVS {
			continue
		}
		key := evsKey{attr.ID, attr.VendorID, attr.VendorType}
		prev, dup = d.evsByKey[key]
		if !dup {
			prev, dup = batchEVS[key]
		}
		if dup {
			return fmt.Errorf("duplicate EVS attribute (id %d, vendor %d, vendor-type %d): %q and %q",
				attr.ID, attr.VendorID, attr.VendorType, prev.Name, attr.Name)
		}
		batchEVS[key] = attr
	}
	return nil
}

// AddVendor adds a vendor and its attributes to the dictionary.
// Returns an error if any vendor attribute name conflicts with existing standard or vendor attributes,
// or if a (vendor-id, attr-id) pair is already registered.
func (d *Dictionary) AddVendor(vendor *VendorDefinition) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if vendor == nil {
		return fmt.Errorf("nil vendor definition")
	}

	typeOctets, err := validateVendorFormat(vendor)
	if err != nil {
		return err
	}

	if err := validateBatch(vendor.Attributes, d.allAttrByName, d.childParentByName, false); err != nil {
		return err
	}
	maxType := uint64(1)<<(8*typeOctets) - 1
	for _, attr := range vendor.Attributes {
		if uint64(attr.ID) > maxType {
			return fmt.Errorf("vendor attribute %q ID %d does not fit in %d type octets", attr.Name, attr.ID, typeOctets)
		}
	}

	// Enforce global uniqueness of the (vendor-id, attr-id) pair across every
	// vendor definition already registered, so a repeated vendor ID or a split
	// definition cannot silently overwrite an existing attribute.
	if existing := d.vendorAttrByID[vendor.ID]; existing != nil {
		for _, attr := range vendor.Attributes {
			if prev, dup := existing[attr.ID]; dup {
				return fmt.Errorf("duplicate vendor attribute (vendor %d, id %d): %q and %q", vendor.ID, attr.ID, prev.Name, attr.Name)
			}
		}
	}

	// A split registration of the same vendor ID must agree on the VSA header
	// format (the widths drive every encode/decode of that vendor), and the
	// stored definition must keep listing every attribute. A merged copy is
	// stored so neither caller-supplied definition is mutated; the first
	// registration's name is kept (the name is documentation only).
	if prev, ok := d.vendorByID[vendor.ID]; ok {
		if prev.TypeOctets != vendor.TypeOctets || prev.LengthOctets != vendor.LengthOctets {
			return fmt.Errorf("vendor ID %d re-registered with VSA format %d,%d, already registered with %d,%d",
				vendor.ID, vendor.TypeOctets, vendor.LengthOctets, prev.TypeOctets, prev.LengthOctets)
		}
		merged := &VendorDefinition{
			ID:           vendor.ID,
			Name:         prev.Name,
			TypeOctets:   prev.TypeOctets,
			LengthOctets: prev.LengthOctets,
			Attributes:   append(append([]*AttributeDefinition{}, prev.Attributes...), vendor.Attributes...),
		}
		d.vendorByID[vendor.ID] = merged
	} else {
		d.vendorByID[vendor.ID] = vendor
	}

	if d.vendorAttrByID[vendor.ID] == nil {
		d.vendorAttrByID[vendor.ID] = make(map[uint32]*AttributeDefinition)
	}

	for _, attr := range vendor.Attributes {
		d.vendorAttrByID[vendor.ID][attr.ID] = attr
		d.allAttrByName[attr.Name] = attr
		d.attrNameToVendorID[attr.Name] = vendor.ID
		d.indexChildren(attr)
	}

	return nil
}

// validateVendorFormat verifies the FreeRADIUS-compatible Vendor-Type and
// Vendor-Length widths before they reach the wire encoder. The supported type
// widths are 1, 2, and 4 octets; lengths are absent, 1 octet, or 2 octets.
func validateVendorFormat(vendor *VendorDefinition) (int, error) {
	if vendor.TypeOctets == 0 {
		if vendor.LengthOctets != 0 {
			return 0, fmt.Errorf("vendor %q sets length_octets without type_octets", vendor.Name)
		}
		return 1, nil // the zero-value format is RFC 2865 format=1,1
	}

	switch vendor.TypeOctets {
	case 1, 2, 4:
	default:
		return 0, fmt.Errorf("vendor %q has unsupported type_octets %d", vendor.Name, vendor.TypeOctets)
	}
	switch vendor.LengthOctets {
	case 0, 1, 2:
	default:
		return 0, fmt.Errorf("vendor %q has unsupported length_octets %d", vendor.Name, vendor.LengthOctets)
	}
	return int(vendor.TypeOctets), nil
}

// LookupStandardByID finds a standard attribute by ID
func (d *Dictionary) LookupStandardByID(id uint32) (*AttributeDefinition, bool) {
	d.mu.RLock()
	attr, exists := d.standardByID[id]
	d.mu.RUnlock()
	return attr, exists
}

// lookupEVS finds an EVS definition by packed ID, Vendor-Id and Vendor-Type.
// Without a vendor match it falls back to the VendorID 0 catch-all of the
// packed ID: Vendor-Id 0 is Reserved (IANA), so no real vendor uses it.
func (d *Dictionary) lookupEVS(id, vendorID uint32, vendorType uint8) (*AttributeDefinition, bool) {
	d.mu.RLock()
	attr, exists := d.evsByKey[evsKey{id, vendorID, vendorType}]
	if !exists {
		attr, exists = d.evsByKey[evsKey{id: id}]
	}
	d.mu.RUnlock()
	return attr, exists
}

// isEVSCatchAll reports whether def is the VendorID 0 / VendorType 0 EVS
// definition that lookupEVS falls back to.
func isEVSCatchAll(def *AttributeDefinition) bool {
	return def.DataType == DataTypeEVS && def.VendorID == 0 && def.VendorType == 0
}

// LookupStandardByName finds a standard attribute by name
func (d *Dictionary) LookupStandardByName(name string) (*AttributeDefinition, bool) {
	d.mu.RLock()
	attr, exists := d.standardByName[name]
	d.mu.RUnlock()
	return attr, exists
}

// LookupVendorByID finds a vendor by ID
func (d *Dictionary) LookupVendorByID(vendorID uint32) (*VendorDefinition, bool) {
	d.mu.RLock()
	vendor, exists := d.vendorByID[vendorID]
	d.mu.RUnlock()
	return vendor, exists
}

// LookupVendorAttributeByID finds a vendor attribute by vendor ID and attribute ID
func (d *Dictionary) LookupVendorAttributeByID(vendorID, attrID uint32) (*AttributeDefinition, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if attrs, ok := d.vendorAttrByID[vendorID]; ok {
		if attr, ok := attrs[attrID]; ok {
			return attr, true
		}
	}
	return nil, false
}

// LookupByAttributeName finds an attribute by name (works for both standard and vendor attributes)
func (d *Dictionary) LookupByAttributeName(name string) (*AttributeDefinition, bool) {
	d.mu.RLock()
	attr, exists := d.allAttrByName[name]
	d.mu.RUnlock()
	return attr, exists
}

// LookupVendorIDByAttributeName finds the vendor ID for a vendor attribute by its name.
// Returns (vendorID, true) if the attribute is a vendor attribute, or (0, false) if not found or is a standard attribute.
func (d *Dictionary) LookupVendorIDByAttributeName(name string) (uint32, bool) {
	d.mu.RLock()
	vendorID, exists := d.attrNameToVendorID[name]
	d.mu.RUnlock()
	return vendorID, exists
}

// GetAllAttributes returns all attributes in the dictionary (both standard and vendor)
func (d *Dictionary) GetAllAttributes() []*AttributeDefinition {
	d.mu.RLock()
	defer d.mu.RUnlock()

	attrs := make([]*AttributeDefinition, 0, len(d.allAttrByName))
	for _, attr := range d.allAttrByName {
		attrs = append(attrs, attr)
	}
	return attrs
}

// GetAllVendors returns all vendors in the dictionary
func (d *Dictionary) GetAllVendors() []*VendorDefinition {
	d.mu.RLock()
	defer d.mu.RUnlock()

	vendors := make([]*VendorDefinition, 0, len(d.vendorByID))
	for _, vendor := range d.vendorByID {
		vendors = append(vendors, vendor)
	}
	return vendors
}
