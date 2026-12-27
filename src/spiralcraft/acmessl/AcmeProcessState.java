package spiralcraft.acmessl;

import spiralcraft.vfs.Resource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.time.Instant;
import java.util.Date;

import spiralcraft.json.FromJson;
import spiralcraft.json.ToJson;
import spiralcraft.lang.BindException;
import spiralcraft.text.ParseException;

/**
 * Represents the current state of processing of a cert. It is kept in a file,
 *   so that a restart waits out the back-off of the attempts that failed
 *   before it. The file can be deleted at any time, which clears the back-off
 *   for the next start.
 * 
 * @author mike
 *
 */
public class AcmeProcessState
{
  private static final long FIRST_DELAY_MS=60000;
  private static final long MAX_DELAY_MS=24*60*60000;

  /**
   * The time to wait after a number of failed attempts in a row: a minute after
   *   the first, doubled for each one after it, and a day at most
   */
  public static long backOffMillis(int failures)
  {
    // The day is reached after 11 doublings
    return Math.min(MAX_DELAY_MS,FIRST_DELAY_MS << Math.min(failures-1,11));
  }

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
  private int failureCount;
  private Date nextAttemptTime;
  
  public AcmeProcessState(Resource backingStore)
  { this.backingStore=backingStore; 
  }

  public AcmeProcessStatus getStatus()
  { return this.status;
  }
  
  public void setStatus(AcmeProcessStatus status)
  { this.status=status;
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
   * How many attempts to obtain a certificate have failed in a row
   */
  public int getFailureCount()
  { return failureCount;
  }

  public void setFailureCount(int failureCount)
  { this.failureCount=failureCount;
  }

  /**
   * The time before which no attempt is made, or null for none
   */
  public Date getNextAttemptTime()
  { return nextAttemptTime;
  }

  public void setNextAttemptTime(Date nextAttemptTime)
  { this.nextAttemptTime=nextAttemptTime;
  }

  /**
   * Record a failed attempt. The next one waits for the back-off, or for the
   *   time the provider gave when that is later.
   *
   * @param retryAfter The time the provider gave, or null for none
   */
  public void failed(Instant retryAfter)
  {
    this.failureCount++;
    long next=System.currentTimeMillis()+backOffMillis(failureCount);
    if (retryAfter!=null)
    { next=Math.max(next,retryAfter.toEpochMilli());
    }
    this.nextAttemptTime=new Date(next);
    this.status=AcmeProcessStatus.CertRenewalRequired;
  }

  /**
   * Record that a certificate is in place, which ends the back-off and the use
   *   of any order
   */
  public void succeeded()
  {
    this.failureCount=0;
    this.nextAttemptTime=null;
    this.orderLoc=null;
    this.status=AcmeProcessStatus.CertOperational;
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
