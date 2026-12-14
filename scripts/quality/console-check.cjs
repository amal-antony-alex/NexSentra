// Optional end-to-end check with Playwright and locally installed Chrome.
const { chromium } = require("playwright")
const fs = require("node:fs")
async function check() {
  const browser = await chromium.launch({channel:"chrome",headless:true})
  try {
    const page = await browser.newPage()
    const url=process.env.NEXSENTRA_BASE_URL || (process.argv.includes("--lab-only")?"http://127.0.0.1:18081":"http://127.0.0.1:8080")
    const errors=[]
    page.on("pageerror", error=>errors.push(error.name))
    await page.route("**/*",route=>new URL(route.request().url()).origin===url ? route.continue() : route.abort())
    await page.goto(url)
    await page.getByRole("heading",{name:"NexSentra"}).waitFor()
    const key=fs.readFileSync(process.argv.includes("--lab-only")?".lab.env":".env","utf8").match(/local-viewer:viewer:([a-f0-9]{64})/)[1]
    await page.getByRole("button",{name:"Use API key"}).click()
    await page.getByLabel("API key").fill(key)
    await page.getByRole("button",{name:"Sign in"}).click()
    for (const name of ["Incidents","Approvals","Alerts","Events","Analytics","Intelligence","Playbooks","Performance","Delivery","Audit log","Reviews"]) {
      await page.getByRole("button",{name,exact:true}).click()
      await page.getByRole("heading",{name,exact:true}).waitFor()
      if(name==="Playbooks") await page.getByText(/Phishing response/).first().waitFor()
      if(name==="Intelligence"){
        await page.getByText("Feed history").waitFor()
        if(await page.getByText("Import a JSON snapshot").count())throw new Error("Viewer can access upload")
      }
      if(name==="Performance") await page.getByText("closed cases",{exact:true}).waitFor()
    }
    await page.setViewportSize({width:390,height:844})
    await page.getByRole("button",{name:"Sign out"}).click()
    await page.getByLabel("Username").waitFor()
    if(process.argv.includes("--staging")){
      const lab="http://127.0.0.1:18081"
      const source="check-"+Date.now()
      let reviewId
      for(const role of ["admin","owner","contributor"]){
        const screen=await browser.newPage()
        screen.setDefaultTimeout(10000)
        await screen.route("**/*",route=>new URL(route.request().url()).origin===lab?route.continue():route.abort())
        await screen.goto(lab)
        const secret=fs.readFileSync(".lab.env","utf8").match(new RegExp("local-"+role+":"+role+":([a-f0-9]{64})"))[1]
        await screen.getByRole("button",{name:"Use API key"}).click()
        await screen.getByLabel("API key").fill(secret)
        await screen.getByRole("button",{name:"Sign in"}).click()
        if(role==="admin"){
          await screen.getByRole("button",{name:"Events",exact:true}).click()
          await screen.locator("select[name=source]").selectOption("m365")
          await screen.getByRole("button",{name:"Search events"}).click()
          await screen.getByRole("row").filter({hasText:"mailitemsaccessed"}).first().getByRole("button").click()
          await screen.getByRole("button",{name:"Record 1",exact:true}).click()
          await screen.getByText(/Original m365 event/).waitFor()
          await screen.locator("pre").filter({hasText:"MailItemsAccessed"}).waitFor()
          console.log("Event search and authorized source inspection passed")
          await screen.getByRole("button",{name:"Intelligence"}).click()
          await screen.getByText("Import a JSON snapshot").click()
          const data={version:1,source,valid_hours:1,indicators:[{category:"domains",value:source+".test",reputation:"suspicious"}]}
          await screen.locator("input[type=file]").setInputFiles({
            name:"snapshot.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(data))
          })
          await screen.getByRole("button",{name:"Import snapshot"}).click()
          await screen.getByText(source,{exact:true}).waitFor()
          const stix=JSON.parse(fs.readFileSync("docs/samples/stix.json","utf8"))
          stix.version=Math.floor(Date.now()/1000)
          stix.source=source+"-stix"
          await screen.getByLabel("Feed type").selectOption("stix")
          await screen.locator("input[type=file]").setInputFiles({name:"stix.json",mimeType:"application/json",
            buffer:Buffer.from(JSON.stringify(stix))})
          await screen.getByRole("button",{name:"Import snapshot"}).click()
          await screen.getByText(stix.source,{exact:true}).waitFor()
          await screen.getByLabel("Exact indicator or entity").fill("192.0.2.1")
          await screen.getByRole("button",{name:"Search history"}).click()
          await screen.getByRole("heading",{name:"Historical matches for 192.0.2.1"}).waitFor()
          await screen.locator("table").first().getByRole("button").first().click()
          await screen.getByRole("dialog").waitFor()
          await screen.getByText("Investigation context",{exact:true}).waitFor()
          await screen.getByText("Sign-in activity",{exact:true}).click()
          await screen.getByText(/Forwarded sign-ins for this identifier/).waitFor()
          const related=screen.getByRole("dialog").locator("details").filter({hasText:"Other entities sharing indicators"}).getByRole("button").first()
          const linkedId=(await related.innerText()).trim()
          await related.click()
          await screen.getByRole("dialog").getByText(new RegExp("^INC-"+linkedId+" /")).waitFor()
          console.log("Analyst navigation to a case with a shared indicator passed")
          await screen.getByRole("button",{name:/Close panel/}).click()
          await screen.getByRole("button",{name:"Reviews",exact:true}).click()
          const review=screen.locator("details").filter({has:screen.locator("summary").filter({hasText:/ · open$/})}).first()
          await review.locator("summary").click()
          reviewId=(await review.locator("summary").innerText()).split(" ")[0]
          for(const [key,value] of Object.entries({findings:"Browser review test",impact:"Synthetic case",gap:"No extra change required",
            follow_up:"Review in next drill",owner:"SOC"})){
            await review.locator("[name="+key+"]").fill(value)
          }
          await review.getByRole("button",{name:"Submit findings"}).click()
          await screen.locator("summary").filter({hasText:reviewId+" · "}).filter({hasText:"submitted"}).waitFor()
          console.log("Admin snapshot import, historical evidence and case review submission passed")
          await screen.close()
          continue
        }
        if(role==="contributor"){
          await screen.getByRole("button",{name:"Reviews",exact:true}).click()
          const summary=screen.locator("summary").filter({hasText:reviewId+" · "})
          await summary.click()
          const selectedReview=screen.locator("details").filter({has:summary})
          await selectedReview.getByLabel("Verification note").fill("Independently checked test findings")
          await selectedReview.getByRole("button",{name:"Verify findings"}).click()
          await summary.waitFor({state:"detached"})
          await screen.getByLabel("Review status").selectOption("verified")
          await summary.filter({hasText:"verified"}).waitFor()
          console.log("Browser verification by independent contributor passed")
        }
        await screen.getByRole("button",{name:"Analytics",exact:true}).click()
        const detector=screen.locator(".card").filter({hasText:source})
        if(role==="owner"){
          await screen.getByLabel("Rule name").fill(source)
          await screen.locator("select[name=dataset]").selectOption("signins")
          await screen.locator("select[name=measure]").selectOption("countries")
          await screen.getByLabel("Reason",{exact:true}).fill("Browser preview only")
          await screen.getByRole("button",{name:"Submit detector"}).click()
          await detector.getByText(/Pending review/).waitFor()
          await detector.getByRole("button",{name:"Preview matches"}).click()
          await detector.getByText(/Preview through/).waitFor()
        }else{
          await detector.getByLabel("Detector decision").selectOption("reject")
          await detector.getByPlaceholder("Detector review rationale").fill("No production activation")
          await detector.getByRole("button",{name:"Record detector decision"}).click()
          await detector.locator("h3").filter({hasText:"Rejected"}).waitFor()
          console.log("Scheduled detector builder, read-only preview and independent rejection passed")
        }
        await screen.getByRole("button",{name:"Playbooks"}).click()
        await screen.getByRole("heading",{name:"Playbooks",exact:true}).waitFor()
        await screen.getByRole("heading",{name:"Custom event rules"}).waitFor()
        const rule=screen.locator(".card").filter({hasText:source})
        if(role==="owner"){
          await screen.locator("input[name=event_type]").waitFor()
          for(const [name,value] of Object.entries({source,event_type:"new_event",team:"Identity",reason:"browser review"})){
            await screen.locator("input[name="+name+"]").fill(value)
          }
          await screen.getByRole("button",{name:"Propose rule"}).click()
          await rule.getByText(/pending/).waitFor()
        }else{
          for(const decision of ["attach","detach"]){
            await rule.getByLabel("Review decision").selectOption(decision)
            await rule.getByPlaceholder("Review rationale").fill("Browser review")
            await rule.getByRole("button",{name:"Record decision"}).click()
            await rule.locator("h3").filter({hasText:decision==="attach"?"active":"detach"}).waitFor()
          }
        }
        await screen.close()
      }
      console.log("Staging browser proposal, attachment and detachment passed")
    }
    if(errors.length) throw new Error(errors.join(","))
    console.log("Chrome viewer sign-in, twelve sections and sign-out passed")
  } finally {
    await browser.close()
  }
}
check().catch(error=>{console.error(error.name,error.message.split("\n")[0].slice(0,100));if(process.env.DEBUG_BROWSER==="true")console.error(error.stack);process.exitCode=1})
