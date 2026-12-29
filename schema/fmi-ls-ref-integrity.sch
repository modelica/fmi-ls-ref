<?xml version="1.0" encoding="UTF-8"?>
<!--
  Copyright(c) 2023-2025 Modelica Association Project "FMI". All rights reserved.
  This file is licensed by the copyright holders under the 2-Clause BSD License
  (https://opensource.org/licenses/BSD-2-Clause), see LICENSE.txt.

  Schematron rules for the integrity information of an FMI-LS-REF manifest
  (checksums and signatures) that cannot be expressed in XML Schema 1.0.
  These rules are part of the layered standard.

  Rules that only a specific use case needs (for example "every entry must carry
  a checksum" or "every entry must be signed") deliberately do not appear here:
  they belong into a profile of that use case.
-->
<schema xmlns="http://purl.oclc.org/dsdl/schematron" xml:lang="en" queryBinding="xslt">

  <title>FMI-LS-REF integrity rules</title>

  <ns prefix="ds" uri="http://www.w3.org/2000/09/xmldsig#"/>

  <pattern id="checksums">
    <rule context="/fmiReferences/Core | /fmiReferences/Related">
      <assert test="not(@checksum) or @checksumType" id="REF-INT-001">
        [REF-INT-001] <name/> '<value-of select="@source"/>': checksumType must be present when checksum is present.
      </assert>
      <assert test="@checksum or not(@checksumType)" id="REF-INT-002">
        [REF-INT-002] <name/> '<value-of select="@source"/>': checksumType must not be present without checksum.
      </assert>
      <assert test="@checksum or not(@checksumCanonicalization)" id="REF-INT-003">
        [REF-INT-003] <name/> '<value-of select="@source"/>': checksumCanonicalization must not be present without checksum.
      </assert>
      <assert test="not(@checksum and @checksumType) or
                    (contains(@checksumType,'256') and string-length(@checksum)=64) or
                    (contains(@checksumType,'384') and string-length(@checksum)=96) or
                    (contains(@checksumType,'512') and string-length(@checksum)=128)" id="REF-INT-004">
        [REF-INT-004] <name/> '<value-of select="@source"/>': the length of checksum does not match checksumType.
      </assert>
      <assert test="not(@checksumCanonicalization='xml-c14n11') or
                    not(substring(@source, string-length(@source))='/')" id="REF-INT-005">
        [REF-INT-005] <name/> '<value-of select="@source"/>': checksumCanonicalization xml-c14n11 must not be used for a directory.
      </assert>
    </rule>
  </pattern>

  <pattern id="signatures">
    <rule context="/fmiReferences/Signature">
      <assert test="(@source and not(Content)) or (Content and not(@source))" id="REF-INT-010">
        [REF-INT-010] Signature: exactly one of the source attribute and the Content element must be present.
      </assert>
    </rule>
    <rule context="/fmiReferences/Signature/Content/ds:Signature">
      <assert test="ds:SignedInfo/ds:Reference[starts-with(@URI,'#') and
                    substring(@URI,2)=/fmiReferences/*[self::Core or self::Related or self::Signature]/@id]" id="REF-INT-011">
        [REF-INT-011] An inline XML Signature must cover at least one Core, Related or Signature element of the manifest.
      </assert>
    </rule>
    <rule context="/fmiReferences/Signature/Content/ds:Signature/ds:SignedInfo/ds:Reference">
      <assert test="starts-with(@URI,'#') and string-length(@URI) &gt; 1" id="REF-INT-012">
        [REF-INT-012] A reference of an inline XML Signature must be a same-document reference to an id ('#id'), found '<value-of select="@URI"/>'.
      </assert>
      <assert test="not(/fmiReferences/*[self::Core or self::Related][@id=substring(current()/@URI,2)])
                    or /fmiReferences/*[self::Core or self::Related][@id=substring(current()/@URI,2)]/@checksum" id="REF-INT-013">
        [REF-INT-013] The element '<value-of select="substring(@URI,2)"/>' is covered by a signature and must therefore carry a checksum.
      </assert>
      <assert test="not(ancestor::Signature[1]/@id) or substring(@URI,2) != ancestor::Signature[1]/@id" id="REF-INT-014">
        [REF-INT-014] A signature must not reference the Signature element that contains it.
      </assert>
    </rule>
  </pattern>

</schema>
