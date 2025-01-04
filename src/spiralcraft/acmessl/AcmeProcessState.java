package spiralcraft.acmessl;

import spiralcraft.vfs.Resource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.util.Date;

import spiralcraft.json.FromJson;
import spiralcraft.json.ToJson;
import spiralcraft.lang.BindException;
import spiralcraft.text.ParseException;

/**
 * Represents the current state of processing of a cert
 * 
 * @author mike
 *
 */
public class AcmeProcessState
{
  public static final AcmeProcessState resolve(Resource backingStore)
    throws IOException
  { 
    AcmeProcessState state=new AcmeProcessState(backingStore);
    if (backingStore.exists())
    { state.load();
    }
    return state;
  }
  
  private final Resource backingStore;
  private AcmeProcessStatus status=AcmeProcessStatus.Initial;
  private URL accountLocation;
  private Date lastStatusUpdate;
  private Date lastRenewalCheck;
  private URL orderLoc;
  private Date nextOrderPollTime;
  
  public AcmeProcessState(Resource backingStore)
  { this.backingStore=backingStore; 
  }

  public AcmeProcessStatus getStatus()
  { return this.status;
  }
  
  public void setStatus(AcmeProcessStatus status)
  { this.status=status;
  }
  
  public void advanceStatus(AcmeProcessStatus status)
  { 
    if (this.status==null || this.status.compareTo(status)<0)
    { this.status=status;
    }
  }
  
  public URL getAccountLocation()
  { return accountLocation;
  }
  
  public void setAccountLocation(URL accountLocation)
  { this.accountLocation=accountLocation;
  }
  
  public Date getLastStatusUpdate()
  { return lastStatusUpdate;
  }
  
  public void setLastStatusUpdate(Date lastStatusUpdate)
  { this.lastStatusUpdate=lastStatusUpdate;
  }
  
  public Date getLastRenewalCheck()
  { return lastRenewalCheck;
  }
  
  public void setLastRenewalCheck(Date lastRenewalCheck)
  { this.lastRenewalCheck=lastRenewalCheck;
  }
  
  public URL getOrderLoc()
  { return orderLoc;
  }
  
  public void setOrderLoc(URL orderLoc)
  { this.orderLoc=orderLoc;
  }
  
  public Date getNextOrderPollTime()
  { return nextOrderPollTime;
  }
  
  public void setNextOrderPollTime(Date d)
  { this.nextOrderPollTime=d;
  }
  
  /**
   * Load the Process state from the backing store or create a fresh one.
   */
  public void load()
    throws IOException
  { 
    try (InputStream in=backingStore.getInputStream())
    {
      new FromJson<AcmeProcessState,InputStream>(AcmeProcessState.class)
        .getInputStreamFn().evaluate(in, this);
    }
    catch (BindException x)
    { throw new IOException(x);
    }
    catch (ParseException x)
    { throw new IOException(x);
    }
  }
  
  public void store()
    throws IOException
  {
    try (OutputStream out=backingStore.getOutputStream())
    {
      new ToJson<AcmeProcessState>(AcmeProcessState.class)
        .getOutputStreamFn().evaluate(out,this);
      out.flush();
    }
    catch (BindException x)
    { throw new IOException(x);
    }
  }
}
