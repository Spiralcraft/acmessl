package spiralcraft.acmessl;

import spiralcraft.vfs.Resource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.time.Instant;
import java.util.Date;

import spiralcraft.json.FromJson;
import spiralcraft.json.ToJson;
import spiralcraft.lang.BindException;
import spiralcraft.log.ClassLog;
import spiralcraft.log.Level;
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
  private static final ClassLog log
    =ClassLog.getInstance(AcmeProcessState.class);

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

  /**
   * The state kept in the backing store, or a new one when there is none or it
   *   cannot be read
   */
  public static final AcmeProcessState resolve(Resource backingStore)
    throws IOException
  { 
    AcmeProcessState state=new AcmeProcessState(backingStore);
    if (backingStore.exists())
    {
      try
      { state.load();
      }
      catch (Exception x)
      {
        log.log
          (Level.WARNING
          ,"Starting with a new process state, cannot read "
            +backingStore.getURI()
          ,x
          );
        state=new AcmeProcessState(backingStore);
      }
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
      FromJson<AcmeProcessState,InputStream> reader
        =new FromJson<>(AcmeProcessState.class);
      // Such as those of a later version
      reader.setIgnoreUnrecognizedFields(true);
      reader.getInputStreamFn().evaluate(in, this);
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
    try
    {
      ByteArrayOutputStream out=new ByteArrayOutputStream();
      new ToJson<AcmeProcessState>(AcmeProcessState.class)
        .getOutputStreamFn().evaluate(out,this);
      AcmeCertManager.replaceFile(backingStore,out.toByteArray());
    }
    catch (BindException x)
    { throw new IOException(x);
    }
  }
}
