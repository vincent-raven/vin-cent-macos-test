set ctl to quoted form of (POSIX path of (path to resource "node-control"))
repeat
    try
        set state to do shell script (ctl & " status")
        if state is "Running" then
            set picked to button returned of (display dialog "Your node is running. It starts when you sign in to this Mac." with title "VIN-CENT Member Node" buttons {"Stop node", "Close"} default button "Close")
        else if state is "Stopped" then
            set picked to button returned of (display dialog "Your node is stopped. Start it to run now and at future sign-ins." with title "VIN-CENT Member Node" buttons {"Close", "Start node"} default button "Start node")
        else
            set picked to button returned of (display dialog "Your node is set up but is not answering." with title "VIN-CENT Member Node" buttons {"Close", "Stop node", "Start node"} default button "Close")
        end if
        if picked is "Close" then exit repeat
        if picked is "Start node" then
            do shell script (ctl & " start")
        else
            do shell script (ctl & " stop")
        end if
    on error msg number n
        if n is -128 then exit repeat
        display alert "VIN-CENT Member Node" message msg as warning
        exit repeat
    end try
end repeat
