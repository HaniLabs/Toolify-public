package collector

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProjectDOMLinksRejectsInvalidAndPreservesPairs(t *testing.T) {
	strings := []string{"https://example.com/search", "#document", "A", "SPAN", "#text", "href", "/one", "/two", "data-editable", "headline", "First", "Second", "inline", "visible"}
	nodes := map[string]any{"parentIndex": []int{-1, 0, 1, 2, 0, 4, 5}, "nodeType": []int{9, 1, 1, 3, 1, 1, 3}, "nodeName": []int{1, 2, 3, 4, 2, 3, 4}, "nodeValue": []int{1, 1, 1, 10, 1, 1, 11}, "attributes": [][]int{{}, {5, 6}, {8, 9}, {}, {5, 7}, {8, 9}, {}}}
	layout := map[string]any{"nodeIndex": []int{1, 2, 3, 4, 5, 6}, "bounds": [][]int{{0, 0, 1, 1}, {0, 0, 1, 1}, {0, 0, 1, 1}, {0, 0, 1, 1}, {0, 0, 1, 1}, {0, 0, 1, 1}}, "styles": [][]int{{12, 13}, {12, 13}, {12, 13}, {12, 13}, {12, 13}, {12, 13}}}
	makeRaw := func() []byte {
		raw, _ := json.Marshal(map[string]any{"strings": strings, "documents": []any{map[string]any{"documentURL": 0, "baseURL": 0, "nodes": nodes, "layout": layout}}})
		return raw
	}
	got, err := ProjectDOMLinks(makeRaw(), "https://example.com/search", "data-editable", "headline", 2)
	if err != nil || len(got) != 2 || got[0].Headline != "First" || got[0].URL != "https://example.com/one" || got[1].Headline != "Second" || got[1].URL != "https://example.com/two" {
		t.Fatalf("unexpected projection: %+v %v", got, err)
	}
	if _, err = ProjectDOMLinks(makeRaw(), "https://example.com/wrong", "data-editable", "headline", 2); err == nil {
		t.Fatal("accepted wrong page")
	}
	if _, err = ProjectDOMLinks(makeRaw(), "https://example.com/search", "data-editable", "headline", 3); err == nil {
		t.Fatal("accepted insufficient results")
	}
	strings[7] = "/one"
	if _, err = ProjectDOMLinks(makeRaw(), "https://example.com/search", "data-editable", "headline", 2); err == nil {
		t.Fatal("accepted duplicate URL")
	}
	strings[7] = "/two"
	// Chrome uses StringIndex -1 for empty attribute values; they must not
	// make an unrelated node or the whole page unreadable.
	nodes["attributes"] = [][]int{{}, {5, 6, 8, -1}, {8, 9}, {}, {5, 7}, {8, 9}, {}}
	if _, err = ProjectDOMLinks(makeRaw(), "https://example.com/search", "data-editable", "headline", 2); err != nil {
		t.Fatalf("empty attribute rejected: %v", err)
	}
}

// Chromium 155 headless DOMSnapshot from a locally served, agent-owned fixture.
const chromiumDOMSnapshot = `{"documents":[{"documentURL":0,"title":1,"baseURL":0,"contentLanguage":-1,"encodingName":2,"publicId":-1,"systemId":-1,"frameId":3,"nodes":{"parentIndex":[-1,0,0,2,3,4,3,6,2,8,9,8,11,12,13,14,14,16,14,11,19,20,21,11,23,24,25,11,27,28,29,8],"nodeType":[9,10,1,1,1,3,1,3,1,1,3,1,1,1,1,3,1,3,3,1,1,1,3,1,1,1,3,1,1,1,3,3],"shadowRootType":{"index":[],"value":[]},"nodeName":[4,5,6,9,10,11,12,11,14,15,11,17,18,19,23,11,27,11,11,18,19,23,11,18,19,23,11,18,19,23,11,11],"nodeValue":[-1,-1,-1,-1,-1,1,-1,13,-1,-1,16,-1,-1,-1,-1,26,-1,28,29,-1,-1,-1,31,-1,-1,-1,35,-1,-1,-1,39,40],"backendNodeId":[1,15,16,17,18,19,20,21,22,2,3,4,5,6,23,7,24,8,9,10,11,25,12,26,27,28,29,13,14,30,31,32],"attributes":[[],[],[],[],[],[],[],[],[],[],[],[],[],[20,21],[24,25],[],[],[],[],[],[20,30],[24,25],[],[32,33],[20,34],[24,25],[],[32,36],[20,38],[24,25],[],[]],"textValue":{"index":[],"value":[]},"inputValue":{"index":[],"value":[]},"inputChecked":{"index":[]},"optionSelected":{"index":[]},"contentDocumentIndex":{"index":[],"value":[]},"pseudoType":{"index":[],"value":[]},"pseudoIdentifier":{"index":[],"value":[]},"isClickable":{"index":[13,20,24,28]},"currentSourceURL":{"index":[],"value":[]},"originURL":{"index":[],"value":[]}},"layout":{"nodeIndex":[0,2,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,27,28,29,30],"styles":[[],[7,8],[7,8],[7,8],[7,8],[7,8],[7,8],[22,8],[22,8],[22,8],[22,8],[22,8],[22,8],[7,8],[22,8],[22,8],[22,8],[7,37],[22,37],[22,37],[22,37]],"bounds":[[0,0,756,469],[0,0,756,141.875],[8,21.4375,740,112.4375],[8,21.4375,740,37],[8,21.4375,99.5625,37],[8,79.875,740,54],[8,79.875,740,18],[8,79.875,107.53125,18],[8,79.875,107.53125,18],[8,79.875,30.65625,18],[38.65625,79.875,40.875,18],[38.65625,79.875,40.875,18],[79.53125,79.875,36,18],[8,97.875,740,18],[8,97.875,83.109375,18],[8,97.875,83.109375,18],[8,97.875,83.109375,18],[8,115.875,740,18],[8,115.875,92,18],[8,115.875,92,18],[8,115.875,92,18]],"text":[-1,-1,-1,-1,16,-1,-1,-1,-1,26,-1,28,29,-1,-1,-1,31,-1,-1,-1,39],"stackingContexts":{"index":[0,1]},"offsetRects":[[],[0,0,756,142],[0,0,740,112],[8,21,740,37],[],[8,80,740,54],[8,80,740,18],[8,80,108,18],[8,80,108,18],[],[39,80,41,18],[],[],[8,98,740,18],[8,98,83,18],[8,98,83,18],[],[8,116,740,18],[8,116,92,18],[8,116,92,18],[]],"scrollRects":[[],[0,0,756,469],[0,0,740,112],[0,0,740,37],[],[0,0,740,54],[0,0,740,18],[0,0,0,0],[0,0,0,0],[],[0,0,0,0],[],[],[0,0,740,18],[0,0,0,0],[0,0,0,0],[],[0,0,740,18],[0,0,0,0],[0,0,0,0],[]],"clientRects":[[],[0,0,756,469],[0,0,740,112],[0,0,740,37],[],[0,0,740,54],[0,0,740,18],[0,0,0,0],[0,0,0,0],[],[0,0,0,0],[],[],[0,0,740,18],[0,0,0,0],[0,0,0,0],[],[0,0,740,18],[0,0,0,0],[0,0,0,0],[]]},"textBoxes":{"layoutIndex":[4,9,11,12,16,20],"bounds":[[8,21.4375,99.5625,37],[8,79.875,30.65625,18],[38.65625,79.875,40.875,18],[79.53125,79.875,36,18],[8,97.875,83.109375,18],[8,115.875,92,18]],"start":[0,0,0,0,0,0],"length":[7,4,6,6,12,15]},"scrollOffsetX":0,"scrollOffsetY":0,"contentWidth":756,"contentHeight":469}],"strings":["http://127.0.0.1:18771/","Stories","windows-1252","2D30F6B6F5AB301E61EE1DB2DFC24474","#document","html","HTML","block","visible","HEAD","TITLE","#text","STYLE",".gone{display:none}.invisible{visibility:hidden}","BODY","H1","Results","MAIN","ARTICLE","A","href","/one","inline","SPAN","data-editable","headline","One ","EM","nested"," story","/two","Second story","class","gone","/three","Hidden story","invisible","hidden","/four","Invisible story","\n"]}`

func TestProjectDOMLinksFromActualChromiumSnapshot(t *testing.T) {
	got, err := ProjectDOMLinks([]byte(chromiumDOMSnapshot), "http://127.0.0.1:18771/", "data-editable", "headline", 2)
	if err != nil || len(got) != 2 || got[0].Headline != "One nested story" || got[0].URL != "http://127.0.0.1:18771/one" || got[1].Headline != "Second story" || got[1].URL != "http://127.0.0.1:18771/two" {
		t.Fatalf("unexpected Chromium result: %+v, %v", got, err)
	}
	if _, err := ProjectDOMLinks([]byte(chromiumDOMSnapshot), "http://127.0.0.1:18771/", "data-editable", "headline", 3); err == nil {
		t.Fatal("hidden and invisible stories must not satisfy the count")
	}
}

func TestProjectDOMLinksRejectsMalformedUnicode(t *testing.T) {
	for _, replacement := range []string{`"One \ud800"`, `"One \udc00"`, `"One ` + string([]byte{0xff}) + `"`} {
		raw := strings.Replace(chromiumDOMSnapshot, `"One "`, replacement, 1)
		if _, err := ProjectDOMLinks([]byte(raw), "http://127.0.0.1:18771/", "data-editable", "headline", 2); err == nil {
			t.Fatal("invalid Unicode in protected DOM snapshot accepted")
		}
	}
	for _, tc := range []struct{ replacement, headline string }{
		{`"One \ud83d\ude00 "`, "One 😀 nested story"},
		{`"One \\ud800 "`, `One \ud800 nested story`},
	} {
		raw := strings.Replace(chromiumDOMSnapshot, `"One "`, tc.replacement, 1)
		got, err := ProjectDOMLinks([]byte(raw), "http://127.0.0.1:18771/", "data-editable", "headline", 2)
		if err != nil || len(got) != 2 || got[0].Headline != tc.headline {
			t.Fatalf("valid Unicode projection: %+v %v", got, err)
		}
	}
}
