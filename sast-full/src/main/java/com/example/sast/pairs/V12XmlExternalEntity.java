package com.example.sast.pairs;

import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

/** Pair 12, vulnerable version: XML external entity processing (CWE-611). */
@RestController
public class V12XmlExternalEntity {
    @PostMapping(value = "/v12/parse", consumes = MediaType.APPLICATION_XML_VALUE)
    public String parse(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        Document document = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        return document.getDocumentElement().getTextContent();
    }
}
