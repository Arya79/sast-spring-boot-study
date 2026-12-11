package com.example.sast.pairs;

import java.io.IOException;
import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/** Pair 12, safe version: document type declarations are disabled. */
@RestController
public class S12XmlExternalEntity {
    @PostMapping(value = "/s12/parse", consumes = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> parse(@RequestBody String xml) throws ParserConfigurationException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        try {
            Document document = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            return ResponseEntity.ok(document.getDocumentElement().getTextContent());
        } catch (SAXException e) {
            return ResponseEntity.badRequest().body("invalid XML");
        }
    }
}
